// Package agent runs on every load balancer node: it owns the configuration,
// feeds the proxy and keeps serving the last accepted state on its own.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	cache "github.com/envoyproxy/go-control-plane/pkg/cache/v3"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/certs"
	"github.com/davidocoutoinacio-hash/LBaas/internal/envoy"
	"github.com/davidocoutoinacio-hash/LBaas/internal/geo"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
	"github.com/davidocoutoinacio-hash/LBaas/internal/xds"
)

// Errors returned by Apply.
var (
	ErrProxyUnavailable = errors.New("proxy is not connected")
	ErrConflict         = errors.New("configuration changed concurrently")
	ErrManaged          = errors.New("node is managed by a control plane; change the configuration there")
)

const confirmTimeout = 15 * time.Second

// publisher is the part of the xDS server the agent depends on.
type publisher interface {
	Publish(context.Context, *cache.Snapshot) error
	Wait(context.Context, *cache.Snapshot) error
	Connected() bool
}

// Agent holds the node state.
type Agent struct {
	version    string
	stateDir   string
	acmeSocket string
	managed    bool
	log        *slog.Logger
	xds        publisher
	certs      *certs.Manager
	resolver   *resolver
	admin      *envoy.Admin
	location   geo.Location
	tracing    *xds.Tracing

	apply sync.Mutex // serialises configuration changes

	mu        sync.RWMutex
	config    *model.Config
	snapshot  *cache.Snapshot
	revision  string
	weights   map[string]map[string]int
	lastError string
	applyFail uint64
	adaptive  map[string]*poolState
	pending   bool // resolved addresses still need to be published
}

func (a *Agent) statePath() string { return filepath.Join(a.stateDir, "config.yaml") }

// load returns the last accepted configuration, falling back to the seed file
// and then to an empty configuration.
func (a *Agent) load(seed string) (*model.Config, error) {
	for _, path := range []string{a.statePath(), seed} {
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) && path == a.statePath() {
			continue
		}
		if err != nil {
			return nil, err
		}
		c, err := model.Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return c, nil
	}
	return model.Empty(), nil
}

func (a *Agent) persist(c *model.Config) error {
	data, err := c.YAML()
	if err != nil {
		return err
	}
	tmp := a.statePath() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, a.statePath())
}

func (a *Agent) build(ctx context.Context, c *model.Config, weights map[string]map[string]int) (*cache.Snapshot, error) {
	secrets, err := a.certs.Secrets(c)
	if err != nil {
		return nil, err
	}
	return xds.Build(c, xds.Options{
		Tracing: a.tracing,
		Secrets: secrets, ACMESocket: a.acmeSocket, Weights: weights,
		Addresses: a.resolver.addresses(ctx, c),
	})
}

// boot publishes the saved configuration before any proxy is attached.
func (a *Agent) boot(ctx context.Context, c *model.Config) error {
	snap, err := a.build(ctx, c, nil)
	if err != nil {
		return err
	}
	if err := a.xds.Publish(ctx, snap); err != nil {
		return err
	}
	a.mu.Lock()
	a.config, a.snapshot, a.revision = c, snap, c.Revision()
	a.mu.Unlock()
	return nil
}

// publish sends a snapshot and restores the previous one if the proxy does not
// accept it.
func (a *Agent) publish(ctx context.Context, next, previous *cache.Snapshot) error {
	if !a.xds.Connected() {
		return ErrProxyUnavailable
	}
	if err := a.xds.Publish(ctx, next); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, confirmTimeout)
	defer cancel()
	err := a.xds.Wait(wait, next)
	if err != nil {
		// The caller's context may be gone; restoring must not depend on it.
		if rerr := a.xds.Publish(context.WithoutCancel(ctx), previous); rerr != nil {
			a.log.Error("restoring previous configuration failed", "error", rerr)
		}
	}
	return err
}

// Apply installs a configuration. If ifRevision is not empty it must match the
// current revision. The configuration is saved only after the proxy accepts it.
func (a *Agent) Apply(ctx context.Context, c *model.Config, ifRevision string) (string, error) {
	c = c.Clone()
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		return "", err
	}
	a.apply.Lock()
	defer a.apply.Unlock()
	a.mu.RLock()
	previous, current := a.snapshot, a.revision
	a.mu.RUnlock()
	if ifRevision != "" && ifRevision != current {
		return "", ErrConflict
	}
	next, err := a.build(ctx, c, nil)
	if err == nil {
		err = a.publish(ctx, next, previous)
	}
	if err == nil {
		err = a.persist(c)
		if err != nil {
			_ = a.xds.Publish(context.WithoutCancel(ctx), previous)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.applyFail++
		a.lastError = err.Error()
		return "", err
	}
	a.config, a.snapshot, a.revision = c, next, c.Revision()
	a.weights, a.lastError = nil, ""
	a.log.Info("configuration applied", "revision", a.revision)
	return a.revision, nil
}

// refresh rebuilds the current configuration with new certificates or weights.
func (a *Agent) refresh(ctx context.Context, weights map[string]map[string]int, revision string) error {
	a.apply.Lock()
	defer a.apply.Unlock()
	a.mu.RLock()
	c, previous, current := a.config, a.snapshot, a.revision
	if weights == nil {
		weights = a.weights
	}
	a.mu.RUnlock()
	if revision != "" && revision != current {
		return ErrConflict // computed for a configuration that is gone
	}
	next, err := a.build(ctx, c, weights)
	if err != nil {
		return err
	}
	if err := a.publish(ctx, next, previous); err != nil {
		return err
	}
	a.mu.Lock()
	a.snapshot, a.weights = next, weights
	a.mu.Unlock()
	return nil
}

// Config returns the current configuration.
func (a *Agent) Config() api.ConfigDocument {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return api.ConfigDocument{Revision: a.revision, Managed: a.managed, Config: a.config.Clone()}
}

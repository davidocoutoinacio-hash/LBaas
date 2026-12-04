package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	cache "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/davidocoutoinacio-hash/LBaas/internal/certs"
	"github.com/davidocoutoinacio-hash/LBaas/internal/envoy"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
)

type fakeProxy struct {
	current *cache.Snapshot
	reject  error
	offline bool
}

func (f *fakeProxy) Publish(_ context.Context, s *cache.Snapshot) error { f.current = s; return nil }
func (f *fakeProxy) Wait(context.Context, *cache.Snapshot) error        { return f.reject }
func (f *fakeProxy) Connected() bool                                    { return !f.offline }

func newAgent(t *testing.T, p *fakeProxy) *Agent {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	m, err := certs.New(dir, "", nil, log)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{stateDir: dir, log: log, xds: p, certs: m, resolver: newResolver(), admin: envoy.NewAdmin(dir + "/none"), adaptive: map[string]*poolState{}}
	if err := a.boot(context.Background(), model.Empty()); err != nil {
		t.Fatal(err)
	}
	return a
}

func sample(address string) *model.Config {
	return &model.Config{
		Listeners: []model.Listener{{Name: "web", Port: 8080}, {Name: "tls", Port: 8443, Protocol: "https", TLS: &model.TLS{Mode: "selfsigned", Domains: []string{"a.test"}}}},
		Routes:    []model.Route{{Name: "r", Listener: "web", Pool: "app"}},
		Pools:     []model.Pool{{Name: "app", HealthCheck: &model.HealthCheck{}, Backends: []model.Backend{{Name: "a", Address: address}}}},
	}
}

func TestApplyPersistsOnlyAcceptedConfiguration(t *testing.T) {
	ctx := context.Background()
	p := &fakeProxy{}
	a := newAgent(t, p)
	good, err := a.Apply(ctx, sample("10.0.0.1:80"), "")
	if err != nil {
		t.Fatal(err)
	}
	accepted := p.current

	p.reject = errors.New("bind failed")
	if _, err := a.Apply(ctx, sample("10.0.0.2:80"), ""); err == nil {
		t.Fatal("rejection ignored")
	}
	if p.current != accepted || a.Config().Revision != good {
		t.Fatal("previous configuration not restored")
	}
	saved, err := a.load("")
	if err != nil || saved.Revision() != good {
		t.Fatalf("saved state changed: %v", err)
	}
	p.reject, p.offline = nil, true
	if _, err := a.Apply(ctx, sample("10.0.0.3:80"), ""); !errors.Is(err, ErrProxyUnavailable) {
		t.Fatalf("got %v", err)
	}
	p.offline = false
	if _, err := a.Apply(ctx, sample("10.0.0.3:80"), "stale"); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
}

func TestWeightChangeOnlyResendsEndpoints(t *testing.T) {
	ctx := context.Background()
	p := &fakeProxy{}
	a := newAgent(t, p)
	rev, err := a.Apply(ctx, sample("10.0.0.1:80"), "")
	if err != nil {
		t.Fatal(err)
	}
	before := p.current
	if err := a.refresh(ctx, map[string]map[string]int{"app": {"a": 7}}, rev); err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{resource.ListenerType, resource.ClusterType, resource.RouteType, resource.SecretType} {
		if before.GetVersion(typ) != p.current.GetVersion(typ) {
			t.Errorf("%s would be resent for a weight change", typ)
		}
	}
	if before.GetVersion(resource.EndpointType) == p.current.GetVersion(resource.EndpointType) {
		t.Error("new weight not sent")
	}
	if err := a.refresh(ctx, map[string]map[string]int{}, "gone"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale weights accepted: %v", err)
	}
}

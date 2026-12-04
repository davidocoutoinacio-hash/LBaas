package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/certs"
	"github.com/davidocoutoinacio-hash/LBaas/internal/envoy"
	"github.com/davidocoutoinacio-hash/LBaas/internal/geo"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
	"github.com/davidocoutoinacio-hash/LBaas/internal/sockhttp"
	"github.com/davidocoutoinacio-hash/LBaas/internal/xds"
)

// Options configures a node.
type Options struct {
	Version       string
	StateDir      string // persistent
	RunDir        string // sockets; keep the path short
	SeedFile      string // used only when no state has been saved yet
	MetricsAddr   string // empty disables the metrics listener
	ACMEDirectory string
	ACMEClient    *http.Client
	Envoy         envoy.Settings // Binary empty: the proxy is managed externally
	// Remote, if set, makes the node managed: it receives the configuration
	// from a control plane and local changes are refused.
	Remote func(context.Context, *Agent)
	Log    *slog.Logger
	// Location places the node on the map.
	Location geo.Location
	Shared   certs.Shared    // ACME answers across the cluster
	DNS      certs.DNSSolver // wildcard certificates
	Tracing  *xds.Tracing    // request traces
}

// SocketPath is the local API socket inside a run directory.
func SocketPath(runDir string) string { return filepath.Join(runDir, "agent.sock") }

// Run starts the node and blocks until ctx ends or a component fails.
func Run(ctx context.Context, o Options) error {
	for _, d := range []string{o.StateDir, o.RunDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	xdsSocket := filepath.Join(o.RunDir, "xds.sock")
	acmeSocket := filepath.Join(o.RunDir, "acme.sock")
	adminSocket := filepath.Join(o.RunDir, "envoy-admin.sock")

	manager, err := certs.New(filepath.Join(o.StateDir, "certs"), o.ACMEDirectory, o.ACMEClient, o.Log)
	if err != nil {
		return err
	}
	manager.Shared, manager.DNS = o.Shared, o.DNS
	server := xds.NewServer()
	a := &Agent{
		version: o.Version, stateDir: o.StateDir, acmeSocket: acmeSocket, managed: o.Remote != nil,
		log: o.Log, xds: server, certs: manager, resolver: newResolver(), admin: envoy.NewAdmin(adminSocket),
		adaptive: map[string]*poolState{}, location: o.Location, tracing: o.Tracing,
	}

	cfg, err := a.load(o.SeedFile)
	if err != nil {
		return err
	}
	if err := a.boot(ctx, cfg); err != nil {
		return fmt.Errorf("saved configuration: %w", err)
	}

	// Listen before starting anything, so failures surface immediately and a
	// second agent cannot silently take over the sockets of a running one.
	apiSocket := SocketPath(o.RunDir)
	if conn, err := net.DialTimeout("unix", apiSocket, time.Second); err == nil {
		conn.Close()
		return fmt.Errorf("another agent is already using %s", o.RunDir)
	}
	apiListener, err := sockhttp.Listen(apiSocket)
	if err != nil {
		return err
	}
	acmeListener, err := sockhttp.Listen(acmeSocket)
	if err != nil {
		return err
	}
	var metricsListener net.Listener
	if o.MetricsAddr != "" {
		if metricsListener, err = net.Listen("tcp", o.MetricsAddr); err != nil {
			return fmt.Errorf("metrics listener: %w", err)
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		once  sync.Once
		fatal error
	)
	start := func(name string, f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(); err != nil && ctx.Err() == nil {
				once.Do(func() { fatal = fmt.Errorf("%s: %w", name, err) })
				cancel()
			}
		}()
	}

	// The xDS server outlives the proxy so that draining can complete.
	xdsCtx, stopXDS := context.WithCancel(context.Background())
	xdsDone := make(chan struct{})
	go func() {
		defer close(xdsDone)
		if err := server.Serve(xdsCtx, xdsSocket); err != nil {
			once.Do(func() { fatal = fmt.Errorf("xds: %w", err) })
			cancel()
		}
	}()

	start("local api", func() error { return sockhttp.Serve(ctx, sockhttp.NewServer(a.localAPI()), apiListener) })
	start("acme challenges", func() error { return sockhttp.Serve(ctx, sockhttp.NewServer(manager), acmeListener) })
	if metricsListener != nil {
		start("metrics", func() error { return sockhttp.Serve(ctx, sockhttp.NewServer(a.metricsAPI()), metricsListener) })
	}
	if o.Envoy.Binary != "" {
		s := o.Envoy
		s.XDSSocket, s.AdminSocket = xdsSocket, adminSocket
		s.BootstrapPath = filepath.Join(o.RunDir, "envoy.json")
		start("envoy", func() error {
			// Wait for the xDS socket so the proxy connects on its first try.
			for range 100 {
				if _, err := os.Stat(xdsSocket); err == nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			return envoy.Run(ctx, s, o.Log)
		})
	}
	start("certificates", func() error {
		manager.Run(ctx, func() {
			if err := a.refresh(ctx, nil, ""); err != nil {
				o.Log.Error("installing certificate failed", "error", err)
			}
		})
		return nil
	})
	start("adaptive", func() error {
		for {
			interval := a.Config().Config.Adaptive.Interval.D()
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(interval):
				a.adapt(ctx)
			}
		}
	})
	start("resolver", func() error { a.watch(ctx); return nil })
	start("startup", func() error {
		a.confirm(ctx)
		if o.Remote != nil && ctx.Err() == nil {
			o.Remote(ctx, a)
		}
		return nil
	})

	o.Log.Info("agent started", "revision", cfg.Revision(), "socket", apiSocket)
	<-ctx.Done()
	wg.Wait()
	stopXDS()
	<-xdsDone
	return fatal
}

// confirm waits for the proxy to accept the configuration published at boot.
func (a *Agent) confirm(ctx context.Context) {
	for ctx.Err() == nil {
		a.mu.RLock()
		snap := a.snapshot
		a.mu.RUnlock()
		wait, cancel := context.WithTimeout(ctx, confirmTimeout)
		err := a.xds.Wait(wait, snap)
		cancel()
		if err == nil {
			a.log.Info("proxy is serving the saved configuration")
			return
		}
		a.mu.Lock()
		a.lastError = err.Error()
		a.mu.Unlock()
		if errors.Is(err, xds.ErrRejected) {
			a.log.Error("proxy rejected the saved configuration", "error", err)
			return
		}
		a.log.Warn("waiting for the proxy", "error", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

// localAPI is reachable only through the owner-only Unix socket.
func (a *Agent) localAPI() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, a.Config())
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, a.Status(r.Context()))
	})
	mux.HandleFunc("PUT /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if a.managed {
			fail(w, http.StatusConflict, ErrManaged)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, model.MaxDocumentSize))
		if err != nil {
			fail(w, http.StatusRequestEntityTooLarge, err)
			return
		}
		c, err := model.Parse(data)
		if err != nil {
			fail(w, http.StatusUnprocessableEntity, err)
			return
		}
		rev, err := a.Apply(r.Context(), c, r.Header.Get("If-Match"))
		switch {
		case errors.Is(err, ErrConflict):
			fail(w, http.StatusConflict, err)
		case errors.Is(err, ErrProxyUnavailable):
			fail(w, http.StatusServiceUnavailable, err)
		case err != nil:
			fail(w, http.StatusUnprocessableEntity, err)
		default:
			writeJSON(w, http.StatusOK, map[string]string{"revision": rev})
		}
	})
	return mux
}

func label(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

func (a *Agent) metricsAPI() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if !a.xds.Connected() || !a.admin.Ready(r.Context()) {
			http.Error(w, "proxy not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ready\n")
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		st := a.Status(r.Context())
		a.mu.RLock()
		failures := a.applyFail
		a.mu.RUnlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		bit := func(b bool) int {
			if b {
				return 1
			}
			return 0
		}
		fmt.Fprintf(w, "# TYPE octohorse_config_info gauge\noctohorse_config_info{revision=\"%s\",version=\"%s\"} 1\n", label(st.Revision), label(st.Version))
		fmt.Fprintf(w, "# TYPE octohorse_proxy_connected gauge\noctohorse_proxy_connected %d\n", bit(st.ProxyConnected))
		fmt.Fprintf(w, "# TYPE octohorse_apply_failures_total counter\noctohorse_apply_failures_total %d\n", failures)
		for _, p := range st.Pools {
			for _, b := range p.Backends {
				l := fmt.Sprintf("{pool=\"%s\",backend=\"%s\"}", label(p.Name), label(b.Name))
				fmt.Fprintf(w, "octohorse_backend_healthy%s %d\noctohorse_backend_weight%s %d\n", l, bit(b.Healthy), l, b.Weight)
			}
			if s := p.Signal; s != nil {
				l := fmt.Sprintf("{pool=\"%s\"}", label(p.Name))
				fmt.Fprintf(w, "octohorse_pool_requests_per_second%s %g\noctohorse_pool_forecast_requests_per_second%s %g\noctohorse_pool_error_anomaly%s %d\n",
					l, s.Rate, l, s.Forecast, l, bit(s.Anomaly))
			}
		}
		if proxy, err := a.admin.Prometheus(r.Context()); err == nil {
			_, _ = w.Write(proxy)
		}
	})
	return mux
}

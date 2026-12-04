package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/adaptive"
	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/envoy"
	"github.com/davidocoutoinacio-hash/LBaas/internal/geo"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
	"github.com/davidocoutoinacio-hash/LBaas/internal/xds"
)

// poolState is the adaptive memory of one pool.
type poolState struct {
	engine   *adaptive.Engine
	forecast adaptive.Forecaster
	signal   *adaptive.Signal
	previous map[string]envoy.Host // backend name -> counters
	latency  map[string]float64
	scores   map[string]adaptive.Score
	at       time.Time
}

// match finds the proxy view of a configured backend. A host name may map to
// several addresses, whose counters are added up.
func match(hosts []envoy.Host, pool string, b model.Backend) (envoy.Host, bool) {
	name, port, err := model.SplitAddress(b.Address)
	if err != nil {
		return envoy.Host{}, false
	}
	var out envoy.Host
	found := false
	for _, h := range hosts {
		if h.Cluster != xds.ClusterName(pool) {
			continue
		}
		hhost, hport, err := net.SplitHostPort(h.Address)
		if err != nil || hport != strconv.Itoa(port) || (!sameHost(hhost, name) && !strings.EqualFold(h.Hostname, name)) {
			continue
		}
		out.Healthy = out.Healthy || h.Healthy
		out.Requests += h.Requests
		out.Success += h.Success
		out.Errors += h.Errors
		out.Active += h.Active
		found = true
	}
	return out, found
}

func sameHost(a, b string) bool {
	x, y := net.ParseIP(a), net.ParseIP(b)
	if x != nil && y != nil {
		return x.Equal(y)
	}
	return strings.EqualFold(a, b)
}

var probeClient = &http.Client{
	Transport:     &http.Transport{DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// probe measures how long a backend takes to answer, in milliseconds, or
// returns zero when it does not.
func probe(ctx context.Context, p model.Pool, b model.Backend) float64 {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	// TLS backends are timed by connection setup; the proxy verifies them.
	if p.TLS == nil && p.Protocol == "http1" && p.HealthCheck != nil && p.HealthCheck.Type == "http" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+b.Address+p.HealthCheck.Path, nil)
		if err != nil {
			return 0
		}
		res, err := probeClient.Do(req)
		if err != nil {
			return 0
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		if res.StatusCode >= 500 {
			return 0
		}
		return float64(time.Since(start).Microseconds()) / 1000
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", b.Address)
	if err != nil {
		return 0
	}
	conn.Close()
	return float64(time.Since(start).Microseconds()) / 1000
}

func probeAll(ctx context.Context, p model.Pool) map[string]float64 {
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		out = map[string]float64{}
		sem = make(chan struct{}, 32)
	)
	for _, b := range p.Backends {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			v := probe(ctx, p, b)
			mu.Lock()
			out[b.Name] = v
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func delta(now, before uint64) uint64 {
	if now < before { // the proxy restarted
		return now
	}
	return now - before
}

// adapt runs one observation cycle and, in active mode, publishes new weights.
func (a *Agent) adapt(ctx context.Context) {
	doc := a.Config()
	cfg := doc.Config
	if cfg.Adaptive.Mode == model.AdaptiveOff {
		a.mu.Lock()
		a.adaptive = map[string]*poolState{}
		a.mu.Unlock()
		return
	}
	hosts, err := a.admin.Hosts(ctx)
	if err != nil {
		a.log.Warn("adaptive cycle skipped", "error", err)
		return
	}
	weights := map[string]map[string]int{}
	next := map[string]*poolState{}
	changed := false
	for _, p := range cfg.Pools {
		if p.Algorithm == model.AlgoRandom || len(p.Backends) == 0 {
			continue
		}
		latency := probeAll(ctx, p)
		a.mu.RLock()
		old := a.adaptive[p.Name]
		current := a.weights[p.Name]
		a.mu.RUnlock()
		// Only this goroutine mutates engines; readers see the replaced entry.
		s := &poolState{engine: adaptive.NewEngine(adaptive.DefaultParams()), previous: map[string]envoy.Host{}, latency: latency, scores: map[string]adaptive.Score{}, at: time.Now()}
		if old != nil {
			s.engine, s.forecast = old.engine, old.forecast
		}
		var obs []adaptive.Observation
		var requests, errs uint64
		for _, b := range p.Backends {
			h, found := match(hosts, p.Name, b)
			o := adaptive.Observation{Backend: b.Name, Configured: b.Weight, Healthy: found && h.Healthy && !b.Drain, Latency: latency[b.Name]}
			if found {
				s.previous[b.Name] = h
				o.Active = h.Active
				if old != nil {
					if before, ok := old.previous[b.Name]; ok {
						o.Requests = delta(h.Requests, before.Requests)
						o.Errors = delta(h.Errors, before.Errors)
					}
				}
			}
			requests += o.Requests
			errs += o.Errors
			obs = append(obs, o)
		}
		if old != nil {
			seconds := max(s.at.Sub(old.at).Seconds(), 0.001)
			ratio := 0.0
			if requests > 0 {
				ratio = float64(errs) / float64(requests)
			}
			signal := s.forecast.Observe(float64(requests)/seconds, ratio)
			s.signal = &signal
			if signal.Anomaly {
				a.log.Warn("error rate anomaly", "pool", p.Name, "errorRate", signal.ErrorRate)
			}
		}
		w := map[string]int{}
		for i, score := range s.engine.Step(obs) {
			s.scores[score.Backend] = score
			w[score.Backend] = score.Weight
			before := p.Backends[i].Weight
			if v, ok := current[score.Backend]; ok {
				before = v
			}
			changed = changed || before != score.Weight
		}
		weights[p.Name] = w
		next[p.Name] = s
	}
	a.mu.Lock()
	a.adaptive = next
	a.mu.Unlock()
	if cfg.Adaptive.Mode == model.AdaptiveActive && changed {
		if err := a.refresh(ctx, weights, doc.Revision); err != nil {
			a.log.Warn("adaptive weights not applied", "error", err)
		}
	}
}

// Status collects the live state of the node.
func (a *Agent) Status(ctx context.Context) api.NodeStatus {
	hosts, err := a.admin.Hosts(ctx)
	ready := err == nil && a.admin.Ready(ctx)
	connected := a.xds.Connected()
	traffic, _ := a.admin.Traffic(ctx)
	var certificates []api.Certificate
	if a.certs != nil {
		certificates = a.certs.Inventory()
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	st := api.NodeStatus{
		Version: a.version, Revision: a.revision, Managed: a.managed, LastError: a.lastError,
		ProxyConnected: connected, ProxyReady: ready, Pools: []api.PoolStatus{}, UpdatedAt: time.Now().UTC(),
		Location: a.location, Traffic: traffic, Certificates: certificates,
	}
	for _, h := range hosts {
		if strings.HasPrefix(h.Cluster, "pool_") {
			st.Requests += h.Requests
		}
	}
	for _, p := range a.config.Pools {
		ps := api.PoolStatus{Name: p.Name, Backends: []api.BackendStatus{}}
		state := a.adaptive[p.Name]
		if state != nil {
			ps.Signal = state.signal
		}
		for _, b := range p.Backends {
			bs := api.BackendStatus{Name: b.Name, Address: b.Address, Draining: b.Drain, Weight: b.Weight}
			if b.Location != nil {
				l := geo.Resolve(*b.Location)
				bs.Location = &l
			}
			if w, ok := a.weights[p.Name][b.Name]; ok {
				bs.Weight = w
			}
			if h, ok := match(hosts, p.Name, b); ok {
				bs.Healthy, bs.Active, bs.Requests, bs.Errors = h.Healthy, h.Active, h.Requests, h.Errors
			}
			if state != nil {
				bs.Latency = state.latency[b.Name]
				if s, ok := state.scores[b.Name]; ok {
					bs.Score = s.Score
					if a.config.Adaptive.Mode == model.AdaptiveShadow {
						bs.SuggestedWeight = s.Weight
					}
				}
			}
			ps.Backends = append(ps.Backends, bs)
		}
		st.Pools = append(st.Pools, ps)
	}
	return st
}

package control

import (
	"context"
	"math"
	"net/http"
	"sort"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/adaptive"
	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

type span struct{ length, step time.Duration }

var ranges = map[string]span{
	"15m": {15 * time.Minute, time.Minute},
	"1h":  {time.Hour, time.Minute},
	"24h": {24 * time.Hour, 15 * time.Minute},
	"7d":  {7 * 24 * time.Hour, 2 * time.Hour},
}

// Point is the traffic of one interval.
type Point struct {
	At          time.Time `json:"at"`
	Requests    uint64    `json:"requests"`
	RPS         float64   `json:"rps"`
	Status2xx   uint64    `json:"status2xx"`
	Status3xx   uint64    `json:"status3xx"`
	Status4xx   uint64    `json:"status4xx"`
	Status5xx   uint64    `json:"status5xx"`
	BytesIn     uint64    `json:"bytesIn"`
	BytesOut    uint64    `json:"bytesOut"`
	P50         *float64  `json:"p50"`
	P95         *float64  `json:"p95"`
	P99         *float64  `json:"p99"`
	Connections uint64    `json:"connections"`
	Reported    bool      `json:"reported"` // some node reported in the interval
}

// Summary aggregates a period, for the organization, a node or a region.
type Summary struct {
	Name         string   `json:"name,omitempty"`
	Requests     uint64   `json:"requests"`
	RPS          float64  `json:"rps"` // over the last two minutes
	ErrorRate    float64  `json:"errorRate"`
	Availability *float64 `json:"availability"` // share of requests without a server error
	P50          *float64 `json:"p50"`
	P95          *float64 `json:"p95"`
	P99          *float64 `json:"p99"`
	BytesIn      uint64   `json:"bytesIn"`
	BytesOut     uint64   `json:"bytesOut"`
	RateLimited  uint64   `json:"rateLimited"`
	Status2xx    uint64   `json:"status2xx"`
	Status3xx    uint64   `json:"status3xx"`
	Status4xx    uint64   `json:"status4xx"`
	Status5xx    uint64   `json:"status5xx"`
}

// PoolLoad is the demand on a pool and what it is expected to become.
type PoolLoad struct {
	Cluster  string  `json:"cluster"`
	Name     string  `json:"name"`
	Requests uint64  `json:"requests"`
	RPS      float64 `json:"rps"`
	Forecast float64 `json:"forecast"`
	Backends int     `json:"backends"`
	Healthy  int     `json:"healthy"`
	// Recommended is set for pools with an autoscale target.
	Recommended int `json:"recommended,omitempty"`
}

// Analytics is everything the dashboard plots.
type Analytics struct {
	From          time.Time  `json:"from"`
	To            time.Time  `json:"to"`
	StepSeconds   int        `json:"stepSeconds"`
	Series        []Point    `json:"series"`
	Totals        Summary    `json:"totals"`
	Nodes         []Summary  `json:"nodes"`
	Regions       []Summary  `json:"regions"`
	Pools         []PoolLoad `json:"pools"`
	LatencyBounds []float64  `json:"latencyBounds"`
	Latency       []uint64   `json:"latency"` // requests per bucket
}

// percentile interpolates a quantile from a cumulative histogram whose last
// slot is the total.
func percentile(h []uint64, q float64) *float64 {
	if len(h) != len(api.LatencyBounds)+1 || h[len(h)-1] == 0 {
		return nil
	}
	rank := q * float64(h[len(h)-1])
	lower, below := 0.0, 0.0
	for i, bound := range api.LatencyBounds {
		if c := float64(h[i]); c >= rank {
			v := bound
			if c > below {
				v = lower + (bound-lower)*(rank-below)/(c-below)
			}
			return &v
		} else {
			lower, below = bound, c
		}
	}
	v := api.LatencyBounds[len(api.LatencyBounds)-1]
	return &v
}

type accumulator struct {
	store.Sample
	recent uint64
}

func (a *accumulator) add(s store.Sample, recent bool) {
	a.Merge(s)
	if recent {
		a.recent += s.Requests()
	}
}

func (a *accumulator) summary(name string, recentSeconds float64) Summary {
	out := Summary{Name: name, Requests: a.Requests(), RPS: float64(a.recent) / recentSeconds,
		P50: percentile(a.Latency, 0.50), P95: percentile(a.Latency, 0.95), P99: percentile(a.Latency, 0.99),
		BytesIn: a.BytesIn, BytesOut: a.BytesOut, RateLimited: a.RateLimited,
		Status2xx: a.Status2xx, Status3xx: a.Status3xx, Status4xx: a.Status4xx, Status5xx: a.Status5xx}
	if out.Requests > 0 {
		out.ErrorRate = float64(a.Status5xx) / float64(out.Requests)
		v := 1 - out.ErrorRate
		out.Availability = &v
	}
	return out
}

// analyze builds the analytics of an organization, optionally of one cluster.
func (s *Server) analyze(ctx context.Context, st *store.State, org, cluster string, w span, now time.Time) (*Analytics, error) {
	reports, err := s.store.Reports(ctx)
	if err != nil {
		return nil, err
	}
	nodes := map[string]*store.Node{}
	var ids []string
	for id, n := range st.Nodes {
		if n.Org == org && (cluster == "" || n.Cluster == cluster) {
			nodes[id] = n
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	step := int64(w.step / time.Second)
	end := now.Unix()/step*step + step
	start := end - int64(w.length/time.Second)
	samples, err := s.store.Samples(ctx, ids, time.Unix(start, 0))
	if err != nil {
		return nil, err
	}

	count := int((end - start) / step)
	buckets := make([]store.Sample, count)
	seen := make([]bool, count)
	connections := make([]map[string]uint64, count)
	var total accumulator
	perNode, perRegion := map[string]*accumulator{}, map[string]*accumulator{}
	for _, id := range ids {
		perNode[id] = &accumulator{}
	}
	pools := map[string]map[int64]uint64{} // cluster/pool -> minute -> requests
	recentFrom := now.Unix()/60*60 - 60    // the previous and the current minute
	for _, x := range samples {
		i := int((x.Minute - start) / step)
		n := nodes[x.Node]
		if i < 0 || i >= count || n == nil {
			continue
		}
		recent := x.Minute >= recentFrom
		buckets[i].Merge(x)
		seen[i] = true
		if connections[i] == nil {
			connections[i] = map[string]uint64{}
		}
		connections[i][x.Node] = max(connections[i][x.Node], x.Connections)
		total.add(x, recent)
		perNode[x.Node].add(x, recent)
		region := reports[x.Node].Status.Location.Region
		if region == "" {
			region = "sem região"
		}
		if perRegion[region] == nil {
			perRegion[region] = &accumulator{}
		}
		perRegion[region].add(x, recent)
		for pool, v := range x.Pools {
			key := n.Cluster + "/" + pool
			if pools[key] == nil {
				pools[key] = map[int64]uint64{}
			}
			pools[key][x.Minute] += v
		}
	}
	recentSeconds := math.Max(1, float64(now.Unix()-recentFrom))

	out := &Analytics{From: time.Unix(start, 0).UTC(), To: time.Unix(end, 0).UTC(), StepSeconds: int(step),
		Series: make([]Point, count), Nodes: []Summary{}, Regions: []Summary{}, Pools: []PoolLoad{},
		LatencyBounds: api.LatencyBounds, Latency: make([]uint64, len(api.LatencyBounds)+1)}
	for i, b := range buckets {
		from := start + int64(i)*step
		elapsed := math.Max(1, math.Min(float64(step), float64(now.Unix()-from)))
		var conns uint64
		for _, c := range connections[i] {
			conns += c
		}
		out.Series[i] = Point{At: time.Unix(from, 0).UTC(), Requests: b.Requests(), RPS: float64(b.Requests()) / elapsed,
			Status2xx: b.Status2xx, Status3xx: b.Status3xx, Status4xx: b.Status4xx, Status5xx: b.Status5xx,
			BytesIn: b.BytesIn, BytesOut: b.BytesOut, Connections: conns, Reported: seen[i],
			P50: percentile(b.Latency, 0.50), P95: percentile(b.Latency, 0.95), P99: percentile(b.Latency, 0.99)}
	}
	out.Totals = total.summary("", recentSeconds)
	// The histogram is shown per bucket rather than cumulative.
	var previous uint64
	for i, v := range total.Latency {
		if i < len(out.Latency) && v >= previous {
			out.Latency[i], previous = v-previous, v
		}
	}
	for _, id := range ids {
		out.Nodes = append(out.Nodes, perNode[id].summary(id, recentSeconds))
	}
	for name, a := range perRegion {
		out.Regions = append(out.Regions, a.summary(name, recentSeconds))
	}
	sort.Slice(out.Regions, func(i, j int) bool { return out.Regions[i].Requests > out.Regions[j].Requests })
	out.Pools = poolLoads(st, org, cluster, nodes, reports, pools, now)
	return out, nil
}

// poolLoads combines the demand on each pool with the health reported by nodes.
func poolLoads(st *store.State, org, cluster string, nodes map[string]*store.Node, reports map[string]store.Report, series map[string]map[int64]uint64, now time.Time) []PoolLoad {
	out := []PoolLoad{}
	for _, cl := range st.Clusters {
		if cl.Org != org || (cluster != "" && cl.Name != cluster) {
			continue
		}
		for _, p := range cl.Current().Config.Pools {
			load := PoolLoad{Cluster: cl.Name, Name: p.Name, Backends: len(p.Backends)}
			healthy := map[string]bool{}
			for id, n := range nodes {
				rep, ok := reports[id]
				if n.Cluster != cl.Name || !ok || now.Sub(rep.Seen) > offlineAfter {
					continue
				}
				for _, ps := range rep.Status.Pools {
					if ps.Name != p.Name {
						continue
					}
					for _, b := range ps.Backends {
						healthy[b.Name] = healthy[b.Name] || b.Healthy
					}
				}
			}
			for _, h := range healthy {
				if h {
					load.Healthy++
				}
			}
			minutes := series[cl.Name+"/"+p.Name]
			for _, v := range minutes {
				load.Requests += v
			}
			// Forecast from the last complete half hour.
			var f adaptive.Forecaster
			var signal adaptive.Signal
			last := now.Unix()/60*60 - 60
			for m, started := last-29*60, false; m <= last; m += 60 {
				// Time before the first request is unknown, not idle.
				if started = started || minutes[m] > 0; !started {
					continue
				}
				signal = f.Observe(float64(minutes[m])/60, 0)
			}
			load.RPS, load.Forecast = signal.Rate, signal.Forecast
			if a := p.Autoscale; a != nil {
				want := int(math.Ceil(math.Max(load.RPS, load.Forecast) / float64(a.TargetRPS)))
				load.Recommended = max(a.Min, min(a.Max, want))
			}
			out = append(out, load)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cluster+"/"+out[i].Name < out[j].Cluster+"/"+out[j].Name })
	return out
}

func (s *Server) analytics(w http.ResponseWriter, r *http.Request, c caller) error {
	name := r.URL.Query().Get("range")
	if name == "" {
		name = "1h"
	}
	window, ok := ranges[name]
	if !ok {
		return errorf(http.StatusBadRequest, "range must be 15m, 1h, 24h or 7d")
	}
	out, err := s.analyze(r.Context(), c.st, c.org, r.URL.Query().Get("cluster"), window, time.Now())
	if err != nil {
		return err
	}
	respond(w, http.StatusOK, out)
	return nil
}

package store

import (
	"slices"
	"time"
)

// Retention is how long traffic samples are kept.
const Retention = 7 * 24 * time.Hour

// Sample is the traffic of one node during one minute.
type Sample struct {
	Node        string            `json:"node"`
	Minute      int64             `json:"minute"` // Unix time, truncated
	Status2xx   uint64            `json:"s2,omitempty"`
	Status3xx   uint64            `json:"s3,omitempty"`
	Status4xx   uint64            `json:"s4,omitempty"`
	Status5xx   uint64            `json:"s5,omitempty"`
	BytesIn     uint64            `json:"in,omitempty"`
	BytesOut    uint64            `json:"out,omitempty"`
	RateLimited uint64            `json:"limited,omitempty"`
	Connections uint64            `json:"conns,omitempty"` // highest seen
	Latency     []uint64          `json:"latency,omitempty"`
	Pools       map[string]uint64 `json:"pools,omitempty"` // upstream requests
	Healthy     uint64            `json:"healthy,omitempty"`
	Backends    uint64            `json:"backends,omitempty"` // observations
}

func poolRequests(r Report) map[string]uint64 {
	out := map[string]uint64{}
	for _, p := range r.Status.Pools {
		for _, b := range p.Backends {
			out[p.Name] += b.Requests
		}
	}
	return out
}

// sampleOf is the activity between two reports of a node. The first report of
// a node only establishes the baseline.
func sampleOf(node string, previous, current Report) Sample {
	s := Sample{Node: node, Minute: current.Seen.Unix() / 60 * 60}
	now, before := current.Status.Traffic, previous.Status.Traffic
	s.Connections = now.Connections
	for _, p := range current.Status.Pools {
		for _, b := range p.Backends {
			s.Backends++
			if b.Healthy {
				s.Healthy++
			}
		}
	}
	if previous.Seen.IsZero() {
		return s
	}
	s.Status2xx = served(before.Status2xx, now.Status2xx)
	s.Status3xx = served(before.Status3xx, now.Status3xx)
	s.Status4xx = served(before.Status4xx, now.Status4xx)
	s.Status5xx = served(before.Status5xx, now.Status5xx)
	s.BytesIn = served(before.BytesIn, now.BytesIn)
	s.BytesOut = served(before.BytesOut, now.BytesOut)
	s.RateLimited = served(before.RateLimited, now.RateLimited)
	if len(now.Latency) > 0 {
		s.Latency = make([]uint64, len(now.Latency))
		for i, v := range now.Latency {
			var old uint64
			if i < len(before.Latency) {
				old = before.Latency[i]
			}
			s.Latency[i] = served(old, v)
		}
	}
	old := poolRequests(previous)
	for name, v := range poolRequests(current) {
		if n := served(old[name], v); n > 0 {
			if s.Pools == nil {
				s.Pools = map[string]uint64{}
			}
			s.Pools[name] = n
		}
	}
	return s
}

// Merge adds the counters of another sample of the same node and period.
func (s *Sample) Merge(o Sample) {
	s.Status2xx += o.Status2xx
	s.Status3xx += o.Status3xx
	s.Status4xx += o.Status4xx
	s.Status5xx += o.Status5xx
	s.BytesIn += o.BytesIn
	s.BytesOut += o.BytesOut
	s.RateLimited += o.RateLimited
	s.Connections = max(s.Connections, o.Connections)
	s.Healthy += o.Healthy
	s.Backends += o.Backends
	if len(o.Latency) > len(s.Latency) {
		s.Latency = append(s.Latency, make([]uint64, len(o.Latency)-len(s.Latency))...)
	}
	for i, v := range o.Latency {
		s.Latency[i] += v
	}
	if len(o.Pools) > 0 {
		pools := map[string]uint64{}
		for k, v := range s.Pools {
			pools[k] = v
		}
		for k, v := range o.Pools {
			pools[k] += v
		}
		s.Pools = pools
	}
}

// Requests is the number of HTTP responses.
func (s Sample) Requests() uint64 { return s.Status2xx + s.Status3xx + s.Status4xx + s.Status5xx }

// addSample appends to the series of a node, merging the current minute and
// dropping expired entries.
func addSample(series []Sample, s Sample) []Sample {
	if n := len(series); n > 0 && series[n-1].Minute == s.Minute {
		merged := series[n-1]
		merged.Latency = slices.Clone(merged.Latency)
		merged.Merge(s)
		series[n-1] = merged
		return series
	}
	series = append(series, s)
	cut := s.Minute - int64(Retention/time.Second)
	i := 0
	for i < len(series) && series[i].Minute < cut {
		i++
	}
	return series[i:]
}

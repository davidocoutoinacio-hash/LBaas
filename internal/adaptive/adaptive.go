// Package adaptive implements Adaptive Traffic Intelligence: it turns periodic
// observations into backend weights. It never takes part in request routing.
package adaptive

import "math"

// Observation describes one backend over the last interval.
type Observation struct {
	Backend    string
	Configured int // weight declared by the operator
	Healthy    bool
	Latency    float64 // milliseconds; zero or less means unknown
	Requests   uint64  // completed in the interval
	Errors     uint64
	Active     uint64 // requests in flight
}

// Score is the evaluation of one backend.
type Score struct {
	Backend string  `json:"backend"`
	Score   float64 `json:"score"` // smoothed, 0 to 1
	Weight  int     `json:"weight"`
}

// Params tunes the engine.
type Params struct {
	CapacityShare float64 // weight of free capacity
	LatencyShare  float64 // weight of latency
	SuccessShare  float64 // weight of success rate
	Smoothing     float64 // exponential moving average factor, 0 to 1
	Hysteresis    float64 // minimum change, as a fraction of the configured weight
	MaxStep       float64 // maximum change per cycle, same unit
	Floor         float64 // minimum weight, same unit
}

// DefaultParams returns conservative settings.
func DefaultParams() Params {
	return Params{CapacityShare: 0.2, LatencyShare: 0.4, SuccessShare: 0.4, Smoothing: 0.3, Hysteresis: 0.05, MaxStep: 0.2, Floor: 0.1}
}

type state struct {
	score  float64
	weight int
	seeded bool
}

const tolerance = 10.0 // milliseconds

// Engine keeps the smoothed state of one pool.
type Engine struct {
	params Params
	states map[string]*state
}

// NewEngine creates an engine.
func NewEngine(p Params) *Engine { return &Engine{params: p, states: map[string]*state{}} }

// Step consumes one interval and returns the weights to use. Health is a gate:
// unhealthy backends keep their weight, since the proxy already excludes them.
// A backend without latency data falls back towards its configured weight.
func (e *Engine) Step(obs []Observation) []Score {
	p := e.params
	best, maxLoad := math.MaxFloat64, 0.0
	for _, o := range obs {
		if !o.Healthy || o.Configured <= 0 {
			continue
		}
		if o.Latency > 0 {
			best = math.Min(best, o.Latency)
		}
		maxLoad = math.Max(maxLoad, float64(o.Active)/float64(o.Configured))
	}

	seen := map[string]bool{}
	top := 0.0
	for _, o := range obs {
		seen[o.Backend] = true
		s := e.states[o.Backend]
		if s == nil {
			s = &state{score: 1, weight: o.Configured}
			e.states[o.Backend] = s
		}
		if !o.Healthy || o.Latency <= 0 {
			s.seeded = false
			continue
		}
		capacity := 1.0
		// A handful of requests in flight is noise, not saturation.
		if load := float64(o.Active) / float64(o.Configured); maxLoad > 0 && o.Active > 4 {
			capacity = 1 - 0.8*load/maxLoad
		}
		// The tolerance keeps differences of a few milliseconds from mattering.
		latency := math.Min(1, (best+tolerance)/(o.Latency+tolerance))
		success := 1.0
		if o.Requests > 0 {
			success = 1 - math.Min(1, float64(o.Errors)/float64(o.Requests))
		}
		// A weighted geometric mean: a very bad factor cannot be offset by
		// good values in the others.
		raw := math.Pow(math.Pow(capacity, p.CapacityShare)*math.Pow(latency, p.LatencyShare)*math.Pow(success, p.SuccessShare),
			1/(p.CapacityShare+p.LatencyShare+p.SuccessShare))
		if success < 0.9 {
			raw *= success // penalise clearly degraded backends
		}
		if s.seeded {
			s.score += p.Smoothing * (raw - s.score)
		} else {
			s.score, s.seeded = 1+p.Smoothing*(raw-1), true
		}
		top = math.Max(top, s.score)
	}

	out := make([]Score, 0, len(obs))
	for _, o := range obs {
		s := e.states[o.Backend]
		base := float64(o.Configured)
		target := base
		if s.seeded && top > 0 {
			target = base * s.score / top
		}
		if o.Healthy {
			floor := math.Max(1, p.Floor*base)
			target = math.Max(floor, math.Min(base, target))
			delta := target - float64(s.weight)
			if math.Abs(delta) >= p.Hysteresis*base || (target == base && delta != 0) {
				limit := p.MaxStep * base
				delta = math.Max(-limit, math.Min(limit, delta))
				s.weight = int(math.Round(float64(s.weight) + delta))
			}
			s.weight = int(math.Max(floor, math.Min(base, float64(s.weight))))
		}
		score := 0.0
		if o.Healthy {
			score = s.score
		}
		out = append(out, Score{Backend: o.Backend, Score: score, Weight: s.weight})
	}
	for name := range e.states {
		if !seen[name] {
			delete(e.states, name)
		}
	}
	return out
}

// Forecaster predicts the request rate of a pool with Holt's linear method and
// flags values far outside the recent behaviour.
type Forecaster struct {
	level, trend   float64
	mean, variance float64
	n              int
}

// Signal is the result of one forecaster update.
type Signal struct {
	Rate      float64 `json:"requestsPerSecond"`
	Forecast  float64 `json:"forecast"` // expected rate a few intervals ahead
	ErrorRate float64 `json:"errorRate"`
	Anomaly   bool    `json:"anomaly"`
}

const (
	horizon = 6
	warmup  = 12
)

// Observe adds the request and error rates of one interval.
func (f *Forecaster) Observe(rate, errorRate float64) Signal {
	if f.n == 0 {
		f.level = rate
		f.mean = errorRate
	} else {
		prev := f.level
		f.level = 0.4*rate + 0.6*(f.level+f.trend)
		f.trend = 0.2*(f.level-prev) + 0.8*f.trend
	}
	anomaly := false
	if f.n >= warmup {
		deviation := errorRate - f.mean
		anomaly = errorRate > 0.05 && deviation > 3*math.Sqrt(f.variance)+0.02
	}
	if !anomaly { // an incident must not become the new normal
		diff := errorRate - f.mean
		f.mean += 0.1 * diff
		f.variance = 0.9 * (f.variance + 0.1*diff*diff)
	}
	f.n++
	return Signal{Rate: rate, Forecast: math.Max(0, f.level+horizon*f.trend), ErrorRate: errorRate, Anomaly: anomaly}
}

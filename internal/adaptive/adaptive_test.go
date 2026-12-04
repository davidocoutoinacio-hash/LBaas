package adaptive

import "testing"

func obs(name string, latency float64) Observation {
	return Observation{Backend: name, Configured: 100, Healthy: true, Latency: latency, Requests: 100}
}

func TestSlowBackendLosesWeightGradually(t *testing.T) {
	e := NewEngine(DefaultParams())
	previous := 100
	var out []Score
	for range 40 {
		out = e.Step([]Observation{obs("fast", 10), obs("slow", 200)})
		if previous-out[1].Weight > 20 {
			t.Fatalf("step too large: %d -> %d", previous, out[1].Weight)
		}
		previous = out[1].Weight
	}
	if out[0].Weight != 100 || out[1].Weight >= 80 || out[1].Weight < 10 {
		t.Fatalf("unexpected weights: %+v", out)
	}
	for range 60 {
		out = e.Step([]Observation{obs("fast", 10), obs("slow", 10)})
	}
	if out[1].Weight < 95 {
		t.Fatalf("recovered backend stayed penalised: %+v", out[1])
	}
}

func TestJitterDoesNotMoveWeights(t *testing.T) {
	e := NewEngine(DefaultParams())
	for i := range 50 {
		out := e.Step([]Observation{obs("a", 20+float64(i%2)), obs("b", 21-float64(i%2))})
		if out[0].Weight != 100 || out[1].Weight != 100 {
			t.Fatalf("oscillation at %d: %+v", i, out)
		}
	}
}

func TestFailingAndUnknownBackends(t *testing.T) {
	e := NewEngine(DefaultParams())
	bad := obs("bad", 10)
	bad.Errors = 90
	var out []Score
	for range 60 {
		out = e.Step([]Observation{obs("good", 10), bad})
	}
	if out[1].Weight > 30 || out[1].Weight < 10 {
		t.Fatalf("error rate not penalised or floor broken: %+v", out[1])
	}
	for range 20 {
		out = e.Step([]Observation{obs("good", 10), obs("bad", 0)})
	}
	if out[1].Weight != 100 {
		t.Fatalf("missing metrics must restore configured weight: %+v", out[1])
	}
}

func TestForecasterTrendAndAnomaly(t *testing.T) {
	var f Forecaster
	var s Signal
	for i := range 30 {
		s = f.Observe(float64(100+10*i), 0.001)
	}
	if s.Forecast <= s.Rate || s.Anomaly {
		t.Fatalf("expected growth without anomaly: %+v", s)
	}
	if s = f.Observe(400, 0.4); !s.Anomaly {
		t.Fatalf("error spike not detected: %+v", s)
	}
}

func TestMillisecondNoiseAndExtremeLatency(t *testing.T) {
	e := NewEngine(DefaultParams())
	var out []Score
	for range 60 {
		out = e.Step([]Observation{obs("a", 0.4), obs("b", 1.9), obs("c", 300)})
	}
	if out[1].Weight < 90 {
		t.Fatalf("sub-millisecond noise penalised: %+v", out[1])
	}
	if out[2].Weight > 35 {
		t.Fatalf("very slow backend keeps too much traffic: %+v", out[2])
	}
}

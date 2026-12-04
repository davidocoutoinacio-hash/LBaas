package envoy

import (
	"bufio"
	"bytes"
	"context"
	"math"
	"strconv"
	"strings"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
)

// Traffic sums the downstream counters of every listener.
func (a *Admin) Traffic(ctx context.Context) (api.Traffic, error) {
	body, err := a.Prometheus(ctx)
	if err != nil {
		return api.Traffic{}, err
	}
	return parseTraffic(body), nil
}

func label(labels, name string) string {
	_, rest, ok := strings.Cut(labels, name+`="`)
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(rest, `"`)
	return v
}

func parseTraffic(body []byte) api.Traffic {
	t := api.Traffic{Latency: make([]uint64, len(api.LatencyBounds)+1)}
	scan := bufio.NewScanner(bytes.NewReader(body))
	scan.Buffer(make([]byte, 64<<10), 1<<20)
	for scan.Scan() {
		line := scan.Text()
		if !strings.HasPrefix(line, "envoy_http_") && !strings.HasPrefix(line, "envoy_tcp_") {
			continue
		}
		name, rest, ok := strings.Cut(line, "{")
		if !ok {
			continue
		}
		end := strings.LastIndexByte(rest, '}')
		if end < 0 {
			continue
		}
		labels := rest[:end]
		if label(labels, "envoy_http_conn_manager_prefix") == "admin" {
			continue
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(rest[end+1:]), 64)
		if err != nil || f < 0 || math.IsInf(f, 0) || math.IsNaN(f) {
			continue
		}
		v := uint64(f)
		switch name {
		case "envoy_http_downstream_rq_xx":
			switch label(labels, "envoy_response_code_class") {
			case "2":
				t.Status2xx += v
			case "3":
				t.Status3xx += v
			case "4":
				t.Status4xx += v
			case "5":
				t.Status5xx += v
			}
		case "envoy_http_downstream_cx_rx_bytes_total", "envoy_tcp_downstream_cx_rx_bytes_total":
			t.BytesIn += v
		case "envoy_http_downstream_cx_tx_bytes_total", "envoy_tcp_downstream_cx_tx_bytes_total":
			t.BytesOut += v
		case "envoy_http_downstream_cx_active", "envoy_tcp_downstream_cx_active":
			t.Connections += v
		case "envoy_http_local_rate_limit_rate_limited":
			t.RateLimited += v
		case "envoy_http_downstream_rq_time_bucket":
			if i, ok := bucket(label(labels, "le")); ok {
				t.Latency[i] += v
			}
		}
	}
	return t
}

// bucket maps a histogram bound to its slot. Bounds that are not tracked are
// skipped, which is exact because the buckets are cumulative.
func bucket(le string) (int, bool) {
	if le == "+Inf" {
		return len(api.LatencyBounds), true
	}
	f, err := strconv.ParseFloat(le, 64)
	if err != nil {
		return 0, false
	}
	for i, b := range api.LatencyBounds {
		if f == b {
			return i, true
		}
	}
	return 0, false
}

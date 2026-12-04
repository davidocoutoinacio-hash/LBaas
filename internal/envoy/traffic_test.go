package envoy

import "testing"

func TestParseTraffic(t *testing.T) {
	body := `# TYPE envoy_http_downstream_rq_xx counter
envoy_http_downstream_rq_xx{envoy_response_code_class="2",envoy_http_conn_manager_prefix="web"} 19
envoy_http_downstream_rq_xx{envoy_response_code_class="5",envoy_http_conn_manager_prefix="web"} 1
envoy_http_downstream_rq_xx{envoy_response_code_class="2",envoy_http_conn_manager_prefix="admin"} 500
envoy_http_downstream_cx_rx_bytes_total{envoy_http_conn_manager_prefix="web"} 100
envoy_tcp_downstream_cx_rx_bytes_total{envoy_tcp_prefix="raw"} 5
envoy_http_downstream_rq_time_bucket{envoy_http_conn_manager_prefix="web",le="0.5"} 3
envoy_http_downstream_rq_time_bucket{envoy_http_conn_manager_prefix="web",le="1"} 12
envoy_http_downstream_rq_time_bucket{envoy_http_conn_manager_prefix="web",le="+Inf"} 20
`
	got := parseTraffic([]byte(body))
	if got.Status2xx != 19 || got.Status5xx != 1 || got.BytesIn != 105 {
		t.Fatalf("counters: %+v", got)
	}
	if got.Latency[0] != 12 || got.Latency[len(got.Latency)-1] != 20 {
		t.Fatalf("histogram: %v", got.Latency)
	}
}

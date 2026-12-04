package envoy

import "testing"

func TestParseHosts(t *testing.T) {
	hosts, err := parseHosts([]byte(`{"cluster_statuses":[{"name":"pool_app","host_statuses":[
	 {"hostname":"app1","address":{"socket_address":{"address":"10.0.0.1","port_value":80}},
	  "stats":[{"name":"rq_total","value":"12"},{"name":"rq_error","value":"2"},{"name":"cx_active"}],
	  "health_status":{"eds_health_status":"HEALTHY"}},
	 {"address":{"socket_address":{"address":"10.0.0.2","port_value":80}},"health_status":{"failed_active_health_check":true}},
	 {"address":{"pipe":{"path":"/x"}}}]}]}`))
	if err != nil || len(hosts) != 2 {
		t.Fatalf("%v %+v", err, hosts)
	}
	if !hosts[0].Healthy || hosts[0].Requests != 12 || hosts[0].Errors != 2 || hosts[1].Healthy {
		t.Fatalf("%+v", hosts)
	}
}

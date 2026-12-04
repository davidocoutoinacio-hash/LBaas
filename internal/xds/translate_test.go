package xds

import (
	"testing"

	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
)

func TestHTTP3AndTracing(t *testing.T) {
	c, err := model.Parse([]byte(`
apiVersion: octohorse/v1
listeners: [{name: secure, protocol: https, port: 443, http3: true, tls: {mode: selfsigned, domains: [a.example.com]}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	tracing, err := ParseTracing("collector:4317", 5)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Build(c, Options{Tracing: tracing, Secrets: map[string]Certificate{SecretName("secure", "a.example.com"): {}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Consistent(); err != nil {
		t.Fatal(err)
	}
	listeners := s.GetResources(resource.ListenerType)
	quic, ok := listeners["secure_h3"].(*listener.Listener)
	if !ok || quic.UdpListenerConfig.GetQuicOptions() == nil || len(quic.FilterChains) != 1 {
		t.Fatalf("QUIC listener missing: %v", listeners)
	}
	if _, ok := s.GetResources(resource.ClusterType)[tracingCluster]; !ok {
		t.Fatal("collector cluster missing")
	}
	if _, err := model.Parse([]byte(`{apiVersion: octohorse/v1, listeners: [{name: a, port: 80, http3: true}]}`)); err == nil {
		t.Fatal("http3 accepted without TLS")
	}
}

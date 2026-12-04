package agent

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/davidocoutoinacio-hash/LBaas/internal/envoy"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
)

func TestResolverFiltersAndKeepsLastAnswer(t *testing.T) {
	answer := []netip.Addr{netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("::1")}
	var fail error
	r := newResolver()
	r.lookup = func(context.Context, string) ([]netip.Addr, error) { return answer, fail }
	c := &model.Config{Pools: []model.Pool{{Name: "p", Backends: []model.Backend{{Name: "a", Address: "app.test:80"}, {Name: "b", Address: "10.1.1.1:80"}}}}}
	got := r.addresses(context.Background(), c)
	if len(got) != 1 || len(got["app.test"]) != 1 || got["app.test"][0].String() != "10.0.0.2" {
		t.Fatalf("%v", got)
	}
	fail = errors.New("dns down")
	if r.update(context.Background(), []string{"app.test"}) || len(r.addresses(context.Background(), c)["app.test"]) != 1 {
		t.Fatal("last known address lost")
	}
}

func TestMatchAddsUpAddresses(t *testing.T) {
	hosts := []envoy.Host{
		{Cluster: "pool_p", Address: "10.0.0.1:80", Hostname: "app.test", Requests: 3},
		{Cluster: "pool_p", Address: "10.0.0.2:80", Hostname: "app.test", Requests: 4, Healthy: true},
		{Cluster: "pool_other", Address: "10.0.0.1:80", Hostname: "app.test", Requests: 100},
	}
	h, ok := match(hosts, "p", model.Backend{Address: "app.test:80"})
	if !ok || h.Requests != 7 || !h.Healthy {
		t.Fatalf("%+v", h)
	}
}

package dns

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"
)

func TestGeography(t *testing.T) {
	c, err := Parse([]byte(`
zone: example.com
nameServers: [ns1.example.com]
regions:
  - {name: brazil, countries: [br]}
  - {name: europe, continents: [EU]}
  - {name: lab, networks: [10.0.0.0/8]}
records:
  - name: app
    endpoints: [{address: 192.0.2.1, region: brazil}]
`))
	if err != nil {
		t.Fatal(err)
	}
	s := New(c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.Locate = func(a netip.Addr) (string, string) {
		if a == netip.MustParseAddr("200.0.0.1") {
			return "BR", "SA"
		}
		return "FR", "EU"
	}
	for address, want := range map[string]string{"200.0.0.1": "brazil", "80.0.0.1": "europe", "10.1.1.1": "lab"} {
		if r := s.region(netip.MustParseAddr(address)); r == nil || r.Name != want {
			t.Fatalf("%s: got %+v, want %s", address, r, want)
		}
	}
}

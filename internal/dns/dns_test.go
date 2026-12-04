package dns

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const zone = `
zone: example.com
nameServers: [ns1.example.com]
queriesPerSecond: 5
regions:
  - {name: br, networks: ["200.0.0.0/8"], fallback: [us]}
  - {name: us, networks: ["3.0.0.0/8"]}
  - {name: eu, networks: ["80.0.0.0/8"]}
records:
  - name: app
    answers: 1
    endpoints:
      - {address: 192.0.2.1, region: br}
      - {address: 192.0.2.2, region: us}
      - {address: 192.0.2.3, region: eu}
      - {address: "2001:db8::1", region: br}
`

func server(t testing.TB) *Server {
	c, err := Parse([]byte(zone))
	if err != nil {
		t.Fatal(err)
	}
	return New(c, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func query(name string, typ dnsmessage.Type, subnet []byte) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}}}
	if subnet != nil {
		var h dnsmessage.ResourceHeader
		_ = h.SetEDNS0(1232, 0, false)
		m.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 8, Data: subnet}}}}}
	}
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

func ask(t *testing.T, s *Server, q []byte, from string) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(s.Handle(q, netip.MustParseAddr(from), true)); err != nil {
		t.Fatal(err)
	}
	return m
}

func a(t *testing.T, m dnsmessage.Message) string {
	t.Helper()
	if len(m.Answers) != 1 {
		t.Fatalf("answers: %+v", m)
	}
	return netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A).String()
}

func TestGeoRoutingAndFailover(t *testing.T) {
	s := server(t)
	q := query("APP.Example.com.", dnsmessage.TypeA, nil)
	if got := a(t, ask(t, s, q, "200.1.1.1")); got != "192.0.2.1" {
		t.Fatal("br:", got)
	}
	if got := a(t, ask(t, s, q, "80.1.1.1")); got != "192.0.2.3" {
		t.Fatal("eu:", got)
	}
	// The client subnet sent by the resolver wins over the resolver address.
	if got := a(t, ask(t, s, query("app.example.com.", dnsmessage.TypeA, []byte{0, 1, 24, 0, 80, 1, 1}), "200.1.1.1")); got != "192.0.2.3" {
		t.Fatal("subnet:", got)
	}
	s.records["app.example.com."].targets[0].healthy.Store(false)
	if got := a(t, ask(t, s, q, "200.1.1.1")); got != "192.0.2.2" {
		t.Fatal("fallback:", got)
	}
	for _, x := range s.records["app.example.com."].targets {
		x.healthy.Store(false)
	}
	a(t, ask(t, s, q, "200.1.1.1")) // total outage still answers
}

func TestAuthority(t *testing.T) {
	s := server(t)
	if m := ask(t, s, query("other.org.", dnsmessage.TypeA, nil), "1.1.1.1"); m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
		t.Fatalf("open resolver behaviour: %+v", m)
	}
	if m := ask(t, s, query("nope.example.com.", dnsmessage.TypeA, nil), "1.1.1.1"); m.RCode != dnsmessage.RCodeNameError || len(m.Authorities) != 1 {
		t.Fatalf("nxdomain: %+v", m)
	}
	if m := ask(t, s, query("app.example.com.", dnsmessage.TypeTXT, nil), "1.1.1.1"); m.RCode != 0 || len(m.Authorities) != 1 {
		t.Fatalf("nodata: %+v", m)
	}
	if m := ask(t, s, query("app.example.com.", dnsmessage.TypeAAAA, nil), "1.1.1.1"); len(m.Answers) != 1 {
		t.Fatalf("aaaa: %+v", m)
	}
}

func TestRateLimit(t *testing.T) {
	s := server(t)
	allowed := 0
	for range 100 {
		if s.allow(netip.MustParseAddr("198.51.100.7")) {
			allowed++
		}
	}
	if allowed < 5 || allowed > 10 {
		t.Fatal("allowed", allowed)
	}
}

func FuzzHandle(f *testing.F) {
	s := server(f)
	f.Add(query("app.example.com.", dnsmessage.TypeA, []byte{0, 1, 24, 0, 80, 1, 1}))
	f.Add([]byte{0, 1, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		if out := s.Handle(data, netip.MustParseAddr("1.2.3.4"), true); len(out) > maxUDP {
			t.Fatalf("oversized answer: %d", len(out))
		}
	})
}

func TestRunWithHealthChecks(t *testing.T) {
	var down atomic.Bool
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(503)
		}
	}))
	defer web.Close()
	_, port, _ := net.SplitHostPort(web.Listener.Addr().String())
	c, err := Parse([]byte(`
zone: example.com
listen: 127.0.0.1:0
nameServers: [ns1.example.com]
records:
  - name: app
    check: {url: "http://{address}:` + port + `/", interval: 500ms, unhealthyAfter: 1, healthyAfter: 1}
    endpoints: [{address: 127.0.0.1}]
`))
	if err != nil {
		t.Fatal(err)
	}
	s := New(c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- s.Run(ctx) }()
	target := s.records["app.example.com."].targets[0]
	wait := func(want bool) {
		for range 100 {
			if target.healthy.Load() == want {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("health never became %v", want)
	}
	down.Store(true)
	wait(false)
	down.Store(false)
	wait(true)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

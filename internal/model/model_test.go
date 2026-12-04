package model

import (
	"strings"
	"testing"
)

const valid = `
apiVersion: octohorse/v1
listeners:
  - {name: web, port: 8080}
routes:
  - {name: api, listener: web, hosts: [api.example.com], pool: api}
pools:
  - name: api
    healthCheck: {}
    backends:
      - {name: a, address: "10.0.0.2:8080"}
      - {name: b, address: "backend.internal:8080", weight: 50}
`

func TestParseAppliesDefaults(t *testing.T) {
	c, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Pool("api")
	if p.Algorithm != AlgoLeastRequest || p.Backends[0].Weight != 100 || p.HealthCheck.Path != "/healthz" {
		t.Fatalf("defaults missing: %+v", p)
	}
	out, err := c.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(out); err != nil {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string][2]string{
		"unknown field":      {"port: 8080}", "port: 8080, bogus: 1}"},
		"missing pool":       {"pool: api}", "pool: nope}"},
		"missing listener":   {"listener: web", "listener: nope"},
		"bad port":           {"port: 8080}", "port: 70000}"},
		"unspecified target": {"10.0.0.2:8080", "0.0.0.0:8080"},
		"header injection":   {"hosts: [api.example.com]", `hosts: ["a\r\nb"]`},
		"duplicate address":  {"backend.internal:8080", "10.0.0.2:8080"},
		"https without tls":  {"port: 8080}", "port: 8080, protocol: https}"},
		"sticky algorithm":   {"pool: api}", "pool: api, sticky: {cookie: s}}"},
		"unix socket target": {"10.0.0.2:8080", "/run/envoy.sock"},
	}
	for name, c := range cases {
		doc := strings.Replace(valid, c[0], c[1], 1)
		if doc == valid {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(valid))
	f.Add([]byte("a: &a [*a]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err == nil && c.Validate() != nil {
			t.Fatal("parsed configuration does not validate")
		}
	})
}

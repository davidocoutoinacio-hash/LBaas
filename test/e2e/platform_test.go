//go:build e2e

package e2e

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAutomaticTLS(t *testing.T) {
	// The test CA validates HTTP-01 on port 5002.
	for _, args := range [][]string{
		{"listener", "add", "challenge", "--port", "5002"},
		{"listener", "add", "auto", "--port", "8443", "--tls", "auto", "--domain", "lb.acme.test"},
	} {
		if args[2] == "auto" {
			// Reuse the published TLS port.
			if out, err := octo("", "route", "remove", "app-tls"); err != nil {
				t.Fatal(out)
			}
			if out, err := octo("", "listener", "remove", "secure"); err != nil {
				t.Fatal(out)
			}
		}
		if out, err := octo("", args...); err != nil {
			t.Fatalf("%v: %s", args, out)
		}
	}
	if out, err := octo("", "route", "create", "auto", "--listener", "auto", "--pool", "app"); err != nil {
		t.Fatal(out)
	}
	issuer := ""
	took := eventually(t, 90*time.Second, "certificate from the ACME server", func() bool {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", "127.0.0.1:18443", &tls.Config{ServerName: "lb.acme.test", InsecureSkipVerify: true})
		if err != nil {
			return false
		}
		defer c.Close()
		issuer = c.ConnectionState().PeerCertificates[0].Issuer.CommonName
		return strings.Contains(issuer, "Pebble")
	})
	t.Logf("certificate issued by %q after %s", issuer, took)
}

func TestAdaptiveWeights(t *testing.T) {
	config := `apiVersion: octohorse/v1
listeners: [{name: web, port: 8080}]
routes: [{name: app, listener: web, pool: app}]
pools:
  - name: app
    algorithm: round_robin
    healthCheck: {interval: 2s, timeout: 1s}
    backends:
      - {name: app1, address: "app1:8080"}
      - {name: app2, address: "app2:8080"}
adaptive: {mode: active, interval: 1s}
`
	if out, err := octo(config, "apply", "-f", "-"); err != nil {
		t.Fatal(out)
	}
	if _, err := get("http://127.0.0.1:18082/control?delay=300ms"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = get("http://127.0.0.1:18082/control?delay=0s") }()
	stop := traffic("/")
	var seen map[string]int
	took := eventually(t, 60*time.Second, "slow backend losing share", func() bool {
		seen = backends(30, "/")
		return seen["app1"] >= 3*seen["app2"] && seen["app2"] > 0
	})
	total, failed := stop()
	status, _ := octo("", "status")
	t.Logf("after %s distribution is %v (%d of %d requests failed)\n%s", took, seen, failed, total, status)
	if failed != 0 {
		t.Fatalf("weight updates caused %d failures", failed)
	}
	// Weight updates must not rebuild clusters, which would reset counters.
	var st struct {
		Pools []struct{ Backends []struct{ Requests int64 } }
	}
	raw := must(t, "", "exec", "-T", "lb", "octohorse", "status", "--json")
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatal(err)
	}
	if sum := st.Pools[0].Backends[0].Requests + st.Pools[0].Backends[1].Requests; sum < total {
		t.Fatalf("proxy counters were reset by weight updates: %d < %d", sum, total)
	}
}

const (
	controlURL = "https://127.0.0.1:17443"
	managedURL = "http://127.0.0.1:18090/"
)

func TestManagedNode(t *testing.T) {
	var ca, key string
	eventually(t, 40*time.Second, "control plane", func() bool {
		a, err1 := compose("", "exec", "-T", "control", "cat", "/var/lib/octohorse/ca.pem")
		k, err2 := compose("", "exec", "-T", "control", "cat", "/var/lib/octohorse/admin.key")
		ca, key = a, strings.TrimSpace(k)
		return err1 == nil && err2 == nil
	})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca)) {
		t.Fatal("no CA")
	}
	api := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	call := func(method, path, body string, out any) {
		t.Helper()
		req, _ := http.NewRequest(method, controlURL+path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := api.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		if res.StatusCode >= 300 {
			t.Fatalf("%s %s: %s %s", method, path, res.Status, data)
		}
		if out != nil {
			if err := json.Unmarshal(data, out); err != nil {
				t.Fatal(err)
			}
		}
	}
	var org struct{ ID string }
	call("POST", "/api/v1/orgs", `{"name":"acme","plan":"pro"}`, &org)
	q := "?org=" + org.ID
	config := func(backend string) string {
		return `{"apiVersion":"octohorse/v1","listeners":[{"name":"web","port":8080}],"routes":[{"name":"app","listener":"web","pool":"app"}],
		"pools":[{"name":"app","healthCheck":{"interval":"2s"},"backends":[{"name":"` + backend + `","address":"` + backend + `:8080"}]}]}`
	}
	call("PUT", "/api/v1/clusters/prod/config"+q, config("app1"), nil)
	var token struct{ Token string }
	call("POST", "/api/v1/clusters/prod/tokens"+q, "{}", &token)
	extraEnv = append(extraEnv, "JOIN_TOKEN="+token.Token)
	must(t, "", "up", "-d", "--no-deps", "managed")

	served := func(name string) func() bool {
		return func() bool { r, err := get(managedURL); return err == nil && r.backend == name }
	}
	eventually(t, 60*time.Second, "managed node serving", served("app1"))
	call("PUT", "/api/v1/clusters/prod/config"+q, config("app2"), nil)
	took := eventually(t, 30*time.Second, "pushed change", served("app2"))
	t.Logf("change reached the node in %s", took)
	eventually(t, 30*time.Second, "node in sync", func() bool {
		var nodes []struct{ Online, InSync bool }
		call("GET", "/api/v1/nodes"+q, "", &nodes)
		return len(nodes) == 1 && nodes[0].Online && nodes[0].InSync
	})
	if out, err := compose("", "exec", "-T", "managed", "octohorse", "backend", "remove", "app", "app2"); err == nil || !strings.Contains(out, "managed") {
		t.Fatalf("local change allowed on a managed node: %s", out)
	}

	eventually(t, 60*time.Second, "traffic in the analytics", func() bool {
		_, _ = get(managedURL)
		var a struct {
			Totals struct {
				Requests int
				P95      *float64
			}
		}
		call("GET", "/api/v1/analytics"+q+"&range=15m", "", &a)
		return a.Totals.Requests > 0 && a.Totals.P95 != nil
	})

	// Without the control plane the node keeps serving, even after a restart.
	must(t, "", "stop", "control", "database")
	if !served("app2")() {
		t.Fatal("traffic depends on the control plane")
	}
	must(t, "", "restart", "managed")
	eventually(t, 40*time.Second, "restart without control plane", served("app2"))
}

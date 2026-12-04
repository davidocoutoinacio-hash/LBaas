//go:build e2e

package e2e

import (
	"crypto/tls"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// The proxy must verify the certificate of TLS backends. The ACME test server
// doubles as one, since its authority is mounted in the node.
func TestUpstreamTLSVerification(t *testing.T) {
	config := func(serverName string) string {
		return `apiVersion: octohorse/v1
listeners: [{name: web, port: 8080}]
routes: [{name: secure, listener: web, pool: secure}]
pools:
  - name: secure
    tls: {serverName: ` + serverName + `, caFile: /pebble/minica.pem}
    backends: [{name: pebble, address: "pebble:14000"}]
`
	}
	if out, err := octo(config("localhost"), "apply", "-f", "-"); err != nil {
		t.Fatal(out)
	}
	eventually(t, 30*time.Second, "verified upstream", func() bool {
		r, err := get(web + "/dir")
		return err == nil && r.status == 200 && strings.Contains(r.body, "newOrder")
	})
	if out, err := octo(config("wrong.example.com"), "apply", "-f", "-"); err != nil {
		t.Fatal(out)
	}
	eventually(t, 30*time.Second, "refused upstream", func() bool {
		r, err := get(web + "/dir")
		return err == nil && r.status == 503
	})
}

func TestHTTP3(t *testing.T) {
	config := `apiVersion: octohorse/v1
listeners:
  - {name: secure, protocol: https, port: 8443, http3: true, tls: {mode: selfsigned, domains: [demo.localhost]}}
routes: [{name: app, listener: secure, pool: app}]
pools: [{name: app, backends: [{name: app1, address: "app1:8080"}]}]
`
	if out, err := octo(config, "apply", "-f", "-"); err != nil {
		t.Fatal(out)
	}
	transport := &http3.Transport{TLSClientConfig: &tls.Config{ServerName: "demo.localhost", InsecureSkipVerify: true}}
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	var proto, body, altSvc string
	eventually(t, 30*time.Second, "HTTP/3 answer", func() bool {
		res, err := client.Get("https://127.0.0.1:18443/")
		if err != nil {
			t.Log(err)
			return false
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		proto, body, altSvc = res.Proto, string(data), res.Header.Get("Alt-Svc")
		return res.StatusCode == 200
	})
	if proto != "HTTP/3.0" || !strings.Contains(body, "app1") || !strings.Contains(altSvc, "h3=") {
		t.Fatalf("proto %q body %q alt-svc %q", proto, body, altSvc)
	}
}

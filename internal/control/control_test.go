package control_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/control"
	"github.com/davidocoutoinacio-hash/LBaas/internal/link"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
	"github.com/davidocoutoinacio-hash/LBaas/internal/pki"
	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

type env struct {
	t          *testing.T
	server     *control.Server
	api, nodes *httptest.Server
	client     *http.Client
	admin      string
	log        *slog.Logger
	db         store.Store
}

func setup(t *testing.T) *env {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	ca, err := pki.LoadOrCreate(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := control.New(db, ca, log)
	s.PollInterval, s.PollTimeout = 20*time.Millisecond, time.Second
	serve := func(h http.Handler, clients bool) *httptest.Server {
		cfg, err := s.TLSConfig([]string{"127.0.0.1"}, clients)
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h}
		go func() { _ = srv.Serve(tls.NewListener(l, cfg)) }()
		t.Cleanup(func() { _ = srv.Close() })
		return &httptest.Server{URL: "https://" + l.Addr().String()}
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.PEM)
	secret, err := s.Bootstrap(context.Background())
	if err != nil || secret == "" {
		t.Fatal("bootstrap", err)
	}
	if again, _ := s.Bootstrap(context.Background()); again != "" {
		t.Fatal("bootstrap issued a second administrator key")
	}
	return &env{t: t, server: s, api: serve(s.API(), false), nodes: serve(s.Nodes(), true), admin: secret, log: log, db: db,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}}
}

func (e *env) call(key, method, path, body string, want int) map[string]any {
	e.t.Helper()
	req, err := http.NewRequest(method, e.api.URL+path, bytes.NewBufferString(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	if res.StatusCode != want {
		e.t.Fatalf("%s %s: got %d want %d: %s", method, path, res.StatusCode, want, data)
	}
	out := map[string]any{}
	if json.Unmarshal(data, &out) != nil {
		out["raw"] = string(data)
	}
	return out
}

// tenant creates an organization and its owner key.
func (e *env) tenant(name string) (org, owner string) {
	e.t.Helper()
	org = e.call(e.admin, "POST", "/api/v1/orgs", `{"name":"`+name+`"}`, 201)["id"].(string)
	owner = e.call(e.admin, "POST", "/api/v1/keys?org="+org, `{"name":"owner","role":"owner"}`, 201)["secret"].(string)
	return
}

func config(address string) string {
	return `{"apiVersion":"octohorse/v1","pools":[{"name":"app","backends":[{"name":"a","address":"` + address + `"}]}]}`
}

func TestAuthorizationAndIsolation(t *testing.T) {
	e := setup(t)
	orgA, a := e.tenant("alpha")
	orgB, b := e.tenant("beta")
	e.call(a, "PUT", "/api/v1/clusters/prod/config", config("10.0.0.1:80"), 200)

	e.call("", "GET", "/api/v1/clusters", "", 401)
	e.call("ohk_wrong", "GET", "/api/v1/clusters", "", 401)
	e.call(b, "GET", "/api/v1/clusters/prod", "", 404)
	e.call(b, "GET", "/api/v1/clusters/prod?org="+orgA, "", 403)
	e.call(b, "POST", "/api/v1/clusters/prod/tokens?org="+orgA, "{}", 403)
	e.call(a, "POST", "/api/v1/orgs", `{"name":"evil"}`, 403)
	e.call(a, "POST", "/api/v1/keys", `{"name":"x","role":"platform"}`, 400)
	_ = orgB

	viewer := e.call(a, "POST", "/api/v1/keys", `{"name":"v","role":"viewer"}`, 201)
	v := viewer["secret"].(string)
	e.call(v, "GET", "/api/v1/clusters/prod", "", 200)
	e.call(v, "PUT", "/api/v1/clusters/prod/config", config("10.0.0.2:80"), 403)
	e.call(v, "GET", "/api/v1/audit", "", 403)
	// Another tenant cannot delete the key; its owner can.
	e.call(b, "DELETE", "/api/v1/keys/"+viewer["id"].(string), "", 404)
	e.call(a, "DELETE", "/api/v1/keys/"+viewer["id"].(string), "", 204)
	e.call(v, "GET", "/api/v1/clusters/prod", "", 401)

	if body := e.call(a, "GET", "/api/v1/audit", "", 200)["raw"].(string); strings.Contains(body, a) || !strings.Contains(body, "cluster.apply") {
		t.Fatalf("audit: %s", body)
	}
}

func TestConfigRulesQuotasAndHistory(t *testing.T) {
	e := setup(t)
	_, a := e.tenant("alpha")
	for _, forbidden := range []string{"169.254.169.254:80", "[fe80::1]:80", "[::ffff:169.254.169.254]:80", "metadata.google.internal:80", "127.0.0.1:80", "localhost:80", "[::1]:80"} {
		e.call(a, "PUT", "/api/v1/clusters/prod/config", config(forbidden), 422)
	}
	first := e.call(a, "PUT", "/api/v1/clusters/prod/config", config("10.0.0.1:80"), 200)["revision"].(string)
	e.call(a, "PUT", "/api/v1/clusters/prod/config", config("10.0.0.2:80"), 200)
	req, _ := http.NewRequest("PUT", e.api.URL+"/api/v1/clusters/prod/config", strings.NewReader(config("10.0.0.3:80")))
	req.Header.Set("Authorization", "Bearer "+a)
	req.Header.Set("If-Match", first)
	if res, err := e.client.Do(req); err != nil || res.StatusCode != 409 {
		t.Fatalf("stale write accepted: %v", err)
	}
	if rev := e.call(a, "POST", "/api/v1/clusters/prod/rollback", `{"revision":"`+first+`"}`, 200)["revision"]; rev != first {
		t.Fatalf("rollback gave %v", rev)
	}
	e.call(a, "PUT", "/api/v1/clusters/second/config", config("10.0.0.1:80"), 200)
	e.call(a, "PUT", "/api/v1/clusters/third/config", config("10.0.0.1:80"), 402)
}

func TestBruteForceIsThrottled(t *testing.T) {
	e := setup(t)
	for range 20 {
		e.call("ohk_guess", "GET", "/api/v1/me", "", 401)
	}
	e.call("ohk_guess", "GET", "/api/v1/me", "", 429)
}

type fakeNode struct {
	mu     sync.Mutex
	config *model.Config
}

func (f *fakeNode) Config() api.ConfigDocument {
	f.mu.Lock()
	defer f.mu.Unlock()
	return api.ConfigDocument{Revision: f.config.Revision(), Config: f.config}
}

func (f *fakeNode) Status(context.Context) api.NodeStatus {
	return api.NodeStatus{Revision: f.Config().Revision, Requests: 42}
}

func (f *fakeNode) Apply(_ context.Context, c *model.Config, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.config = c
	return c.Revision(), nil
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 200 {
		if f() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out: " + what)
}

func TestNodeLifecycle(t *testing.T) {
	e := setup(t)
	_, a := e.tenant("alpha")
	e.call(a, "PUT", "/api/v1/clusters/prod/config", config("10.0.0.1:80"), 200)
	token := e.call(a, "POST", "/api/v1/clusters/prod/tokens", "{}", 201)["token"].(string)
	ctx := context.Background()

	// A token pinned to another authority must not even reach the server.
	secret, _, _ := strings.Cut(token, ".")
	if err := link.Join(ctx, t.TempDir(), e.nodes.URL, secret+"."+strings.Repeat("0", 64), "n1"); err == nil || !strings.Contains(err.Error(), "authority") {
		t.Fatalf("impostor accepted: %v", err)
	}
	dir := t.TempDir()
	if err := link.Join(ctx, dir, e.nodes.URL, token, "n1"); err != nil {
		t.Fatal(err)
	}
	if err := link.Join(ctx, t.TempDir(), e.nodes.URL, token, "n2"); err == nil {
		t.Fatal("join token reused")
	}
	// Without a client certificate the node API is closed.
	res, err := e.client.Get(e.nodes.URL + "/agent/v1/config")
	if err != nil || res.StatusCode != 401 {
		t.Fatalf("anonymous node request: %v", err)
	}

	l, err := link.Open(dir, e.log)
	if err != nil {
		t.Fatal(err)
	}
	l.StatusEvery, l.RetryEvery = 50*time.Millisecond, 50*time.Millisecond
	node := &fakeNode{config: model.Empty()}
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); l.Run(run, node) }()
	defer func() { stop(); <-done }()

	address := func() string {
		c := node.Config().Config
		if len(c.Pools) == 0 {
			return ""
		}
		return c.Pools[0].Backends[0].Address
	}
	eventually(t, "initial configuration", func() bool { return address() == "10.0.0.1:80" })
	e.call(a, "PUT", "/api/v1/clusters/prod/config", config("10.0.0.9:80"), 200)
	eventually(t, "update", func() bool { return address() == "10.0.0.9:80" })
	var id string
	eventually(t, "report", func() bool {
		raw := e.call(a, "GET", "/api/v1/nodes", "", 200)["raw"].(string)
		var nodes []struct {
			ID             string
			Online, InSync bool
		}
		if json.Unmarshal([]byte(raw), &nodes) != nil || len(nodes) != 1 {
			return false
		}
		id = nodes[0].ID
		return nodes[0].Online && nodes[0].InSync
	})
	if err := l.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	e.call(a, "PUT", "/api/v1/clusters/prod/config", config("10.0.0.10:80"), 200)
	eventually(t, "update after renewal", func() bool { return address() == "10.0.0.10:80" })

	e.call(a, "DELETE", "/api/v1/nodes/"+id, "", 204)
	e.call(a, "PUT", "/api/v1/clusters/prod/config", config("10.0.0.66:80"), 200)
	time.Sleep(500 * time.Millisecond)
	if address() == "10.0.0.66:80" {
		t.Fatal("revoked node still receives configuration")
	}
	if err := l.Renew(ctx); err == nil {
		t.Fatal("revoked node renewed its certificate")
	}
}

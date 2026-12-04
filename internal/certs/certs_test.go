package certs

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type shared map[string]string

func (s shared) Publish(_ context.Context, token, response string) error {
	s[token] = response
	return nil
}
func (s shared) Lookup(_ context.Context, token string) (string, error) { return s[token], nil }

func TestSharedChallenge(t *testing.T) {
	m, err := New(t.TempDir(), "", nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("a", 43)
	m.Shared = shared{token: token + ".print", strings.Repeat("b", 43): "unrelated"}
	for path, want := range map[string]int{
		challengePath + token:                   200,
		challengePath + strings.Repeat("b", 43): 404, // not an answer for that token
		challengePath + "../x":                  404,
		"/other/" + token:                       404,
	} {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://x"+path, nil))
		if w.Code != want {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
}

func TestCloudflareSolver(t *testing.T) {
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path+" "+r.URL.Query().Get("name"))
		var result any = map[string]string{"id": "rec1"}
		if r.URL.Path == "/zones" {
			result = []any{}
			if r.URL.Query().Get("name") == "example.com" {
				result = []any{map[string]string{"id": "z1"}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": r.Header.Get("Authorization") == "Bearer token", "result": result})
	}))
	defer server.Close()
	c := &Cloudflare{Token: "token", Base: server.URL, Wait: time.Millisecond}
	cleanup, err := c.Present(context.Background(), "_acme-challenge.app.example.com", "value")
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "DELETE /zones/z1/dns_records/rec1 "
	if calls[len(calls)-1] != want {
		t.Fatalf("calls: %q", calls)
	}
	for _, bad := range []string{"cloudflare", "route53", "exec:relative"} {
		if _, err := NewDNSSolver(bad, ""); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}

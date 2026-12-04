package client

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClient(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" || r.URL.Query().Get("org") != "org_1" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"invalid API key"}`))
			return
		}
		_, _ = w.Write([]byte(`{"revision":"abc"}`))
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	c, err := New(server.URL, "k", ca)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := c.Organization("org_1").Apply(context.Background(), "prod", []byte("x"))
	if err != nil || rev != "abc" {
		t.Fatal(rev, err)
	}
	if _, err := c.Apply(context.Background(), "prod", nil); err == nil || err.Error() != "octohorse: 401 invalid API key" {
		t.Fatal(err)
	}
	if _, err := New("http://x", "k", nil); err == nil {
		t.Fatal("plain http accepted")
	}
}

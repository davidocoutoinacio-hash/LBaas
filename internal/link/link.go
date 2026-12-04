// Package link connects an agent to a control plane over mutual TLS.
package link

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/control"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
	"github.com/davidocoutoinacio-hash/LBaas/internal/pki"
)

// Node is what the link needs from an agent.
type Node interface {
	Config() api.ConfigDocument
	Status(context.Context) api.NodeStatus
	Apply(context.Context, *model.Config, string) (string, error)
}

type identity struct {
	URL    string `json:"url"`
	NodeID string `json:"nodeId"`
}

// Link is an enrolled connection.
type Link struct {
	dir string
	id  identity
	ca  *x509.CertPool
	log *slog.Logger
	// Intervals, adjustable in tests.
	StatusEvery, RetryEvery time.Duration

	mu     sync.Mutex
	client *http.Client
	leaf   *x509.Certificate
}

// Enrolled reports whether dir already holds a node identity.
func Enrolled(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "link.json"))
	return err == nil
}

func writeFile(dir, name string, data []byte) error {
	tmp := filepath.Join(dir, name+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

// Join enrolls a new node. The token carries the fingerprint of the control
// plane authority, so the very first connection is already authenticated.
func Join(ctx context.Context, dir, controlURL, token, name string) error {
	secret, fingerprint, ok := strings.Cut(token, ".")
	if !ok || len(fingerprint) != 64 {
		return errors.New("malformed join token")
	}
	u, err := url.Parse(controlURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("control URL must be https://host:port")
	}
	csr, key, err := pki.Request()
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: pki.PinnedTLS(fingerprint, u.Hostname())}}
	var res control.EnrollResponse
	if err := post(ctx, client, controlURL+"/agent/v1/enroll", control.EnrollRequest{Token: secret, Name: name, CSR: string(csr)}, &res); err != nil {
		return fmt.Errorf("enrollment: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	id, err := json.Marshal(identity{URL: controlURL, NodeID: res.NodeID})
	if err != nil {
		return err
	}
	if err := writeFile(dir, "ca.pem", []byte(res.CA)); err != nil {
		return err
	}
	if err := writeFile(dir, "node.pem", append([]byte(res.Certificate), key...)); err != nil {
		return err
	}
	return writeFile(dir, "link.json", id)
}

// Open loads an enrolled identity.
func Open(dir string, log *slog.Logger) (*Link, error) {
	l := &Link{dir: dir, log: log, StatusEvery: 10 * time.Second, RetryEvery: 5 * time.Second}
	data, err := os.ReadFile(filepath.Join(dir, "link.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &l.id); err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	l.ca = x509.NewCertPool()
	if !l.ca.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid control plane authority")
	}
	return l, l.reload()
}

func (l *Link) reload() error {
	data, err := os.ReadFile(filepath.Join(l.dir, "node.pem"))
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return fmt.Errorf("node certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.client != nil {
		l.client.CloseIdleConnections()
	}
	l.leaf = leaf
	l.client = &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: l.ca, Certificates: []tls.Certificate{pair},
	}}}
	return nil
}

func (l *Link) current() (*http.Client, *x509.Certificate) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.client, l.leaf
}

func do(client *http.Client, req *http.Request, out any) (int, error) {
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 2*model.MaxDocumentSize))
	if err != nil {
		return res.StatusCode, err
	}
	if res.StatusCode >= 400 {
		return res.StatusCode, fmt.Errorf("control plane: %s: %s", res.Status, strings.TrimSpace(string(data)))
	}
	if out != nil && res.StatusCode != http.StatusNotModified && res.StatusCode != http.StatusNoContent {
		return res.StatusCode, json.Unmarshal(data, out)
	}
	return res.StatusCode, nil
}

func post(ctx context.Context, client *http.Client, url string, in, out any) error {
	data, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	_, err = do(client, req, out)
	return err
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// Run synchronises the node until ctx ends. Failures never affect traffic.
func (l *Link) Run(ctx context.Context, n Node) {
	var wg sync.WaitGroup
	for _, loop := range []func(context.Context, Node){l.configLoop, l.statusLoop, l.renewLoop} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loop(ctx, n)
		}()
	}
	wg.Wait()
}

func (l *Link) configLoop(ctx context.Context, n Node) {
	rejected, retryAt := "", time.Time{}
	for ctx.Err() == nil {
		known := n.Config().Revision
		if rejected != "" && time.Now().Before(retryAt) {
			known = rejected // wait for something newer before trying again
		}
		client, _ := l.current()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.id.URL+"/agent/v1/config?revision="+url.QueryEscape(known), nil)
		if err != nil {
			l.log.Error("control plane URL", "error", err)
			return
		}
		var doc api.ConfigDocument
		status, err := do(client, req, &doc)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			l.log.Warn("control plane unreachable, serving last configuration", "error", err)
			sleep(ctx, l.RetryEvery)
		case status == http.StatusOK && doc.Config != nil:
			if doc.Revision == n.Config().Revision {
				sleep(ctx, l.RetryEvery)
				continue
			}
			if _, err := n.Apply(ctx, doc.Config, ""); err != nil {
				l.log.Error("configuration from control plane not applied", "revision", doc.Revision, "error", err)
				rejected, retryAt = doc.Revision, time.Now().Add(time.Minute)
				sleep(ctx, l.RetryEvery)
				continue
			}
			rejected = ""
		}
	}
}

func (l *Link) statusLoop(ctx context.Context, n Node) {
	for ctx.Err() == nil {
		if err := l.Report(ctx, n.Status(ctx)); err != nil && ctx.Err() == nil {
			l.log.Debug("status not delivered", "error", err)
		}
		sleep(ctx, l.StatusEvery)
	}
}

// Report sends the node status.
func (l *Link) Report(ctx context.Context, st api.NodeStatus) error {
	client, _ := l.current()
	return post(ctx, client, l.id.URL+"/agent/v1/status", st, nil)
}

// Publish shares an ACME answer with the other nodes of the cluster.
func (l *Link) Publish(ctx context.Context, token, response string) error {
	client, _ := l.current()
	return post(ctx, client, l.id.URL+"/agent/v1/challenge", map[string]string{"token": token, "response": response}, nil)
}

// Lookup fetches an ACME answer published by another node.
func (l *Link) Lookup(ctx context.Context, token string) (string, error) {
	client, _ := l.current()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.id.URL+"/agent/v1/challenge/"+url.PathEscape(token), nil)
	if err != nil {
		return "", err
	}
	var out struct{ Response string }
	_, err = do(client, req, &out)
	return out.Response, err
}

// Renew replaces the node certificate and key.
func (l *Link) Renew(ctx context.Context) error {
	csr, key, err := pki.Request()
	if err != nil {
		return err
	}
	client, _ := l.current()
	var res control.EnrollResponse
	if err := post(ctx, client, l.id.URL+"/agent/v1/renew", map[string]string{"csr": string(csr)}, &res); err != nil {
		return err
	}
	if err := writeFile(l.dir, "node.pem", append([]byte(res.Certificate), key...)); err != nil {
		return err
	}
	return l.reload()
}

func (l *Link) renewLoop(ctx context.Context, _ Node) {
	for ctx.Err() == nil {
		if _, leaf := l.current(); time.Until(leaf.NotAfter) < pki.NodeLifetime/2 {
			if err := l.Renew(ctx); err != nil && ctx.Err() == nil {
				l.log.Warn("certificate renewal failed", "error", err, "expires", leaf.NotAfter)
			}
		}
		sleep(ctx, time.Hour)
	}
}

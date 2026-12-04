// Package client is the Go SDK of the OctoHorse management API.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to a control plane. The zero value is not usable; use New.
type Client struct {
	base, key, org string
	http           *http.Client
}

// Error is a refusal by the control plane.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("octohorse: %d %s", e.Status, e.Message) }

// New creates a client. caPEM is the control plane authority; nil uses the
// system roots.
func New(baseURL, apiKey string, caPEM []byte) (*Client, error) {
	if !strings.HasPrefix(baseURL, "https://") {
		return nil, errors.New("octohorse: the management API requires https")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caPEM != nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("octohorse: no certificate found in the authority")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Client{base: strings.TrimSuffix(baseURL, "/"), key: apiKey, http: &http.Client{Transport: transport, Timeout: 30 * time.Second}}, nil
}

// Organization returns a copy acting on an organization (platform keys).
func (c *Client) Organization(id string) *Client {
	cp := *c
	cp.org = id
	return &cp
}

// Do performs a request against /api/v1. A []byte body is sent as is, other
// values as JSON; out may be nil.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var reader io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	if query == nil {
		query = url.Values{}
	}
	if c.org != "" {
		query.Set("org", c.org)
	}
	target := c.base + "/api/v1" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		var e struct{ Error string }
		_ = json.Unmarshal(data, &e)
		return &Error{res.StatusCode, e.Error}
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// Apply stores a configuration (YAML or JSON) and returns its revision.
func (c *Client) Apply(ctx context.Context, cluster string, document []byte) (string, error) {
	var out struct{ Revision string }
	err := c.Do(ctx, http.MethodPut, "/clusters/"+url.PathEscape(cluster)+"/config", nil, document, &out)
	return out.Revision, err
}

// Rollback restores an earlier revision.
func (c *Client) Rollback(ctx context.Context, cluster, revision string) error {
	return c.Do(ctx, http.MethodPost, "/clusters/"+url.PathEscape(cluster)+"/rollback", nil, map[string]string{"revision": revision}, nil)
}

// JoinToken creates a single use token that enrolls one node.
func (c *Client) JoinToken(ctx context.Context, cluster string) (string, error) {
	var out struct{ Token string }
	err := c.Do(ctx, http.MethodPost, "/clusters/"+url.PathEscape(cluster)+"/tokens", nil, map[string]any{}, &out)
	return out.Token, err
}

// Node is an enrolled load balancer.
type Node struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Cluster string `json:"cluster"`
	Online  bool   `json:"online"`
	InSync  bool   `json:"inSync"`
}

// Nodes lists the nodes of the organization.
func (c *Client) Nodes(ctx context.Context) ([]Node, error) {
	var out []Node
	return out, c.Do(ctx, http.MethodGet, "/nodes", nil, nil, &out)
}

// Analytics returns the traffic of a period: 15m, 1h, 24h or 7d.
func (c *Client) Analytics(ctx context.Context, period string) (map[string]any, error) {
	var out map[string]any
	return out, c.Do(ctx, http.MethodGet, "/analytics", url.Values{"range": {period}}, nil, &out)
}

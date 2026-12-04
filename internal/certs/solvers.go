package certs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

// Shared distributes HTTP-01 answers between the nodes of a cluster.
type Shared interface {
	Publish(ctx context.Context, token, response string) error
	Lookup(ctx context.Context, token string) (string, error)
}

// DNSSolver answers DNS-01 challenges, required for wildcard certificates.
type DNSSolver interface {
	// Present creates a TXT record and returns how to remove it.
	Present(ctx context.Context, name, value string) (func(context.Context) error, error)
}

// NewDNSSolver parses the node option: "cloudflare" or "exec:/path/to/hook".
// The secret is the Cloudflare API token.
func NewDNSSolver(spec, secret string) (DNSSolver, error) {
	switch {
	case spec == "":
		return nil, nil
	case spec == "cloudflare":
		if secret == "" {
			return nil, errors.New("cloudflare DNS requires CLOUDFLARE_API_TOKEN")
		}
		return &Cloudflare{Token: secret}, nil
	case strings.HasPrefix(spec, "exec:/"):
		return execSolver(strings.TrimPrefix(spec, "exec:")), nil
	}
	return nil, fmt.Errorf("unknown DNS solver %q", spec)
}

// execSolver runs "hook present|cleanup NAME VALUE". The hook must return only
// once the record is visible on the authoritative servers.
type execSolver string

func (e execSolver) run(ctx context.Context, action, name, value string) error {
	out, err := exec.CommandContext(ctx, string(e), action, name, value).CombinedOutput()
	if err != nil {
		return fmt.Errorf("DNS hook %s: %w: %.500s", action, err, out)
	}
	return nil
}

func (e execSolver) Present(ctx context.Context, name, value string) (func(context.Context) error, error) {
	if err := e.run(ctx, "present", name, value); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error { return e.run(ctx, "cleanup", name, value) }, nil
}

// Cloudflare manages records through the Cloudflare API.
type Cloudflare struct {
	Token string
	Base  string // overridden in tests
	// Wait is how long to let the record propagate.
	Wait time.Duration
}

func (c *Cloudflare) call(ctx context.Context, method, path string, body, out any) error {
	base := c.Base
	if base == "" {
		base = "https://api.cloudflare.com/client/v4"
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	res, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var envelope struct {
		Success bool
		Result  json.RawMessage
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&envelope); err != nil || !envelope.Success {
		return fmt.Errorf("cloudflare %s: %s", method, res.Status)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(envelope.Result, out)
}

func (c *Cloudflare) zone(ctx context.Context, name string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for i := 0; i < len(labels)-1; i++ {
		var zones []struct{ ID string }
		if err := c.call(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(strings.Join(labels[i:], ".")), nil, &zones); err != nil {
			return "", err
		}
		if len(zones) > 0 {
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("no Cloudflare zone covers %s", name)
}

// Present implements DNSSolver.
func (c *Cloudflare) Present(ctx context.Context, name, value string) (func(context.Context) error, error) {
	zone, err := c.zone(ctx, name)
	if err != nil {
		return nil, err
	}
	var record struct{ ID string }
	in := map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 60}
	if err := c.call(ctx, http.MethodPost, "/zones/"+url.PathEscape(zone)+"/dns_records", in, &record); err != nil {
		return nil, err
	}
	cleanup := func(ctx context.Context) error {
		return c.call(ctx, http.MethodDelete, "/zones/"+url.PathEscape(zone)+"/dns_records/"+url.PathEscape(record.ID), nil, nil)
	}
	wait := c.Wait
	if wait == 0 {
		wait = 20 * time.Second
	}
	select {
	case <-ctx.Done():
		return cleanup, ctx.Err()
	case <-time.After(wait):
	}
	return cleanup, nil
}

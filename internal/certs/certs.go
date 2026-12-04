// Package certs provides TLS material for listeners: operator files,
// self-signed certificates and certificates issued over ACME (HTTP-01, or
// DNS-01 for wildcards).
package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
	"github.com/davidocoutoinacio-hash/LBaas/internal/xds"
)

const (
	renewBefore   = 30 * 24 * time.Hour
	retryAfter    = time.Hour // keeps well below CA rate limits
	challengePath = "/.well-known/acme-challenge/"
)

// Manager owns the certificates of a node. Private keys never leave it.
type Manager struct {
	dir       string
	directory string // ACME directory URL
	client    *http.Client
	log       *slog.Logger

	mu     sync.Mutex
	wanted map[string]string // domain -> contact email
	failed map[string]time.Time
	tokens map[string]string // challenge path -> response
	wake   chan struct{}

	inventory []api.Certificate

	// Set before Run. Shared is nil on standalone nodes, DNS when no provider
	// is configured.
	Shared Shared
	DNS    DNSSolver

	lookups struct {
		since time.Time
		n     int
	}
}

// New creates a manager storing material under dir. An empty directory URL
// selects Let's Encrypt. Using tls.mode "auto" accepts the CA's terms.
func New(dir, directoryURL string, client *http.Client, log *slog.Logger) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if directoryURL == "" {
		directoryURL = acme.LetsEncryptURL
	}
	return &Manager{
		dir: dir, directory: directoryURL, client: client, log: log,
		wanted: map[string]string{}, failed: map[string]time.Time{}, tokens: map[string]string{},
		wake: make(chan struct{}, 1),
	}, nil
}

// Secrets returns certificates for every TLS listener of c. Domains still
// waiting for issuance get a temporary self-signed certificate.
func (m *Manager) Secrets(c *model.Config) (map[string]xds.Certificate, error) {
	out := map[string]xds.Certificate{}
	wanted := map[string]string{}
	for _, l := range c.Listeners {
		t := l.TLS
		if t == nil {
			continue
		}
		if t.Mode == model.TLSFiles {
			crt, err := loadFiles(t.CertFile, t.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("listener %s: %w", l.Name, err)
			}
			out[xds.SecretName(l.Name, "")] = crt
			continue
		}
		for _, d := range t.Domains {
			d = strings.ToLower(d)
			if t.Mode == model.TLSAuto {
				wanted[d] = t.Email
				if crt, leaf, err := m.read("acme", d); err == nil && time.Now().Before(leaf.NotAfter) {
					out[xds.SecretName(l.Name, d)] = crt
					continue
				}
			}
			crt, err := m.selfSigned(d)
			if err != nil {
				return nil, err
			}
			out[xds.SecretName(l.Name, d)] = crt
		}
	}
	inventory := describe(c, out)
	m.mu.Lock()
	m.wanted, m.inventory = wanted, inventory
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
	return out, nil
}

// describe lists what is being served, with expiry dates.
func describe(c *model.Config, secrets map[string]xds.Certificate) []api.Certificate {
	var out []api.Certificate
	add := func(listener, secret string, domains []string) {
		block, _ := pem.Decode(secrets[secret].CertPEM)
		if block == nil {
			return
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return
		}
		if len(domains) == 0 {
			domains = leaf.DNSNames
		}
		out = append(out, api.Certificate{Listener: listener, Domains: domains, NotAfter: leaf.NotAfter.UTC()})
	}
	for _, l := range c.Listeners {
		switch {
		case l.TLS == nil:
		case l.TLS.Mode == model.TLSFiles:
			add(l.Name, xds.SecretName(l.Name, ""), l.TLS.Domains)
		default:
			for _, d := range l.TLS.Domains {
				add(l.Name, xds.SecretName(l.Name, strings.ToLower(d)), []string{d})
			}
		}
	}
	return out
}

// Inventory returns the certificates of the last configuration.
func (m *Manager) Inventory() []api.Certificate {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]api.Certificate(nil), m.inventory...)
}

func loadFiles(certFile, keyFile string) (xds.Certificate, error) {
	cert, err := os.ReadFile(certFile)
	if err != nil {
		return xds.Certificate{}, err
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return xds.Certificate{}, err
	}
	if _, err := tls.X509KeyPair(cert, key); err != nil {
		return xds.Certificate{}, fmt.Errorf("invalid certificate pair: %w", err)
	}
	return xds.Certificate{CertPEM: cert, KeyPEM: key}, nil
}

// path maps a validated domain to a file name inside the store.
func (m *Manager) path(kind, domain string) string {
	return filepath.Join(m.dir, kind+"_"+strings.ReplaceAll(domain, "*", "_wildcard")+".pem")
}

func (m *Manager) read(kind, domain string) (xds.Certificate, *x509.Certificate, error) {
	data, err := os.ReadFile(m.path(kind, domain))
	if err != nil {
		return xds.Certificate{}, nil, err
	}
	var certPEM, keyPEM []byte
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" {
			certPEM = append(certPEM, pem.EncodeToMemory(block)...)
		} else {
			keyPEM = pem.EncodeToMemory(block)
		}
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return xds.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return xds.Certificate{}, nil, err
	}
	return xds.Certificate{CertPEM: certPEM, KeyPEM: keyPEM}, leaf, nil
}

func (m *Manager) write(kind, domain string, crt xds.Certificate) error {
	return writeFile(m.path(kind, domain), append(append([]byte{}, crt.CertPEM...), crt.KeyPEM...))
}

func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func newKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func (m *Manager) selfSigned(domain string) (xds.Certificate, error) {
	if crt, leaf, err := m.read("self", domain); err == nil && time.Until(leaf.NotAfter) > renewBefore {
		return crt, nil
	}
	key, keyPEM, err := newKey()
	if err != nil {
		return xds.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return xds.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: []string{"OctoHorse self-signed"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(domain); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{domain}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return xds.Certificate{}, err
	}
	crt := xds.Certificate{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: keyPEM}
	return crt, m.write("self", domain, crt)
}

// ServeHTTP answers HTTP-01 challenges forwarded by the proxy.
func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	body, ok := m.tokens[r.URL.Path]
	m.mu.Unlock()
	if !ok && r.Method == http.MethodGet {
		body, ok = m.shared(r.Context(), r.URL.Path)
	}
	if !ok || r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, challengePath) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(body))
}

var tokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// shared asks the control plane for the answer to a challenge started by
// another node. Requests come from the internet, so they are rate limited.
func (m *Manager) shared(ctx context.Context, path string) (string, bool) {
	token, found := strings.CutPrefix(path, challengePath)
	if !found || m.Shared == nil || !tokenRe.MatchString(token) {
		return "", false
	}
	m.mu.Lock()
	if time.Since(m.lookups.since) >= time.Minute {
		m.lookups.since, m.lookups.n = time.Now(), 0
	}
	m.lookups.n++
	allowed := m.lookups.n <= 60
	m.mu.Unlock()
	if !allowed {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	response, err := m.Shared.Lookup(ctx, token)
	return response, err == nil && strings.HasPrefix(response, token+".")
}

// Run issues and renews certificates until ctx ends, calling changed after each
// new certificate.
func (m *Manager) Run(ctx context.Context, changed func()) {
	tick := time.NewTicker(10 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-m.wake:
			// Give the proxy time to receive the challenge route.
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
		for _, d := range m.due() {
			issueCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			err := m.issue(issueCtx, d.domain, d.email)
			cancel()
			if err != nil {
				m.log.Error("certificate issuance failed", "domain", d.domain, "error", err)
				m.mu.Lock()
				m.failed[d.domain] = time.Now()
				m.mu.Unlock()
				continue
			}
			m.log.Info("certificate issued", "domain", d.domain)
			changed()
		}
	}
}

type request struct{ domain, email string }

func (m *Manager) due() []request {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []request
	for d, email := range m.wanted {
		if time.Since(m.failed[d]) < retryAfter {
			continue
		}
		if _, leaf, err := m.read("acme", d); err == nil && time.Until(leaf.NotAfter) > renewBefore {
			continue
		}
		out = append(out, request{d, email})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].domain < out[j].domain })
	return out
}

func (m *Manager) accountKey() (crypto.Signer, error) {
	path := filepath.Join(m.dir, "account.key")
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("corrupt ACME account key")
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	key, keyPEM, err := newKey()
	if err != nil {
		return nil, err
	}
	return key, writeFile(path, keyPEM)
}

func (m *Manager) issue(ctx context.Context, domain, email string) error {
	accountKey, err := m.accountKey()
	if err != nil {
		return err
	}
	client := &acme.Client{Key: accountKey, DirectoryURL: m.directory, HTTPClient: m.client, UserAgent: "octohorse"}
	account := &acme.Account{}
	if email != "" {
		account.Contact = []string{"mailto:" + email}
	}
	if _, err := client.Register(ctx, account, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("register account: %w", err)
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return fmt.Errorf("create order: %w", err)
	}
	for _, url := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, url)
		if err != nil {
			return err
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		wanted := "http-01"
		if strings.HasPrefix(domain, "*.") {
			if m.DNS == nil {
				return errors.New("wildcard certificates need a DNS provider (agent --acme-dns)")
			}
			wanted = "dns-01"
		}
		var challenge *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == wanted {
				challenge = c
			}
		}
		if challenge == nil {
			return fmt.Errorf("CA offered no %s challenge", wanted)
		}
		if wanted == "dns-01" {
			value, err := client.DNS01ChallengeRecord(challenge.Token)
			if err != nil {
				return err
			}
			cleanup, err := m.DNS.Present(ctx, "_acme-challenge."+authz.Identifier.Value, value)
			if cleanup != nil {
				defer func() {
					done, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					if err := cleanup(done); err != nil {
						m.log.Warn("DNS challenge record not removed", "domain", domain, "error", err)
					}
				}()
			}
			if err != nil {
				return err
			}
			if err := authorize(ctx, client, challenge, authz.URI); err != nil {
				return err
			}
			continue
		}
		response, err := client.HTTP01ChallengeResponse(challenge.Token)
		if err != nil {
			return err
		}
		path := client.HTTP01ChallengePath(challenge.Token)
		m.mu.Lock()
		m.tokens[path] = response
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			delete(m.tokens, path)
			m.mu.Unlock()
		}()
		if m.Shared != nil {
			if err := m.Shared.Publish(ctx, challenge.Token, response); err != nil {
				m.log.Warn("challenge not shared with the other nodes", "domain", domain, "error", err)
			}
		}
		if err := authorize(ctx, client, challenge, authz.URI); err != nil {
			return err
		}
	}
	orderURL := order.URI
	if order, err = client.WaitOrder(ctx, orderURL); err != nil {
		return fmt.Errorf("order: %w", err)
	}
	key, keyPEM, err := newKey()
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{domain}}, key)
	if err != nil {
		return err
	}
	chain, err := finalize(ctx, client, orderURL, order.FinalizeURL, csr)
	if err != nil {
		return fmt.Errorf("finalize: %w", err)
	}
	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("CA returned an unusable certificate: %w", err)
	}
	return m.write("acme", domain, xds.Certificate{CertPEM: certPEM, KeyPEM: keyPEM})
}

func authorize(ctx context.Context, client *acme.Client, challenge *acme.Challenge, authzURL string) error {
	if _, err := client.Accept(ctx, challenge); err != nil {
		return err
	}
	if _, err := client.WaitAuthorization(ctx, authzURL); err != nil {
		return fmt.Errorf("authorization: %w", err)
	}
	return nil
}

// finalize requests the certificate. Authorities that finalize asynchronously
// may omit the order URL from their answer, which the ACME package then cannot
// follow; in that case the order is polled directly.
func finalize(ctx context.Context, client *acme.Client, orderURL, finalizeURL string, csr []byte) ([][]byte, error) {
	chain, _, err := client.CreateOrderCert(ctx, finalizeURL, csr, true)
	if err == nil {
		return chain, nil
	}
	for {
		order, werr := client.WaitOrder(ctx, orderURL)
		if werr != nil || order.Status != acme.StatusValid && order.Status != acme.StatusProcessing {
			return nil, err // the request itself failed
		}
		if order.Status == acme.StatusValid {
			return client.FetchCert(ctx, order.CertURL, true)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

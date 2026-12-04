// Package control is the multi-tenant management plane. It never carries user
// traffic: nodes fetch their configuration from it and keep working without it.
package control

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/pki"
	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

// Server implements both control plane APIs.
type Server struct {
	store store.Store
	ca    *pki.CA
	log   *slog.Logger
	// PollInterval and PollTimeout drive node long polling.
	PollInterval, PollTimeout time.Duration
	// AllowLoopback permits loopback backends, meaningful only when nodes and
	// applications share a host.
	AllowLoopback bool
	// AllowPrivateWebhooks permits notifications to private addresses.
	AllowPrivateWebhooks bool
	// WebhookClient replaces the guarded client, in tests.
	WebhookClient *http.Client
	// EvaluateEvery is the period of alert evaluation.
	EvaluateEvery time.Duration
	// Currency of invoices, as an ISO 4217 code in lower case.
	Currency string
	Payments Payments
	failures limiter
}

// New creates a server.
func New(s store.Store, ca *pki.CA, log *slog.Logger) *Server {
	return &Server{store: s, ca: ca, log: log, PollInterval: time.Second, PollTimeout: 25 * time.Second, EvaluateEvery: 15 * time.Second, Currency: "usd",
		failures: limiter{max: 20, window: time.Minute, hits: map[string]*window{}}}
}

// httpError carries a status to the client.
type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func errorf(status int, format string, args ...any) error {
	return &httpError{status, fmt.Sprintf(format, args...)}
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	var he *httpError
	if errors.As(err, &he) {
		respond(w, he.status, map[string]string{"error": he.msg})
		return
	}
	// Internal details stay in the log.
	s.log.Error("request failed", "error", err)
	respond(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
}

func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return nil, errorf(http.StatusRequestEntityTooLarge, "request body too large or unreadable")
	}
	return data, nil
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	data, err := readBody(w, r, limit)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return errorf(http.StatusBadRequest, "invalid JSON")
	}
	return nil
}

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system random source is unavailable
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func newID(prefix string) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + "_" + hex.EncodeToString(b)
}

// hashSecret is sufficient because secrets are 256-bit random values.
func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)

func validName(kind, name string) error {
	if !nameRe.MatchString(name) {
		return errorf(http.StatusBadRequest, "%s name must be 1-63 characters of a-z, 0-9 or '-'", kind)
	}
	return nil
}

// limiter slows down credential guessing per source address.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string]*window
}

type window struct {
	since time.Time
	n     int
}

func source(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (l *limiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.hits[key]
	return w != nil && time.Since(w.since) < l.window && w.n >= l.max
}

func (l *limiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 10000 {
		for k, w := range l.hits {
			if time.Since(w.since) >= l.window {
				delete(l.hits, k)
			}
		}
	}
	w := l.hits[key]
	if w == nil || time.Since(w.since) >= l.window {
		w = &window{since: time.Now()}
		l.hits[key] = w
	}
	w.n++
}

// Bootstrap creates the first platform administrator key. It returns an empty
// string when one already exists.
func (s *Server) Bootstrap(ctx context.Context) (string, error) {
	secret := "ohk_" + randomString(32)
	exists := errors.New("exists")
	err := s.store.Update(ctx, func(st *store.State) error {
		for _, k := range st.Keys {
			if k.Role == RolePlatform {
				return exists
			}
		}
		st.Keys[hashSecret(secret)] = &store.Key{ID: newID("key"), Name: "bootstrap", Role: RolePlatform, Hash: hashSecret(secret), Created: time.Now().UTC()}
		st.Record(store.Event{Actor: "system", Action: "key.create", Target: "bootstrap"})
		return nil
	})
	if errors.Is(err, exists) {
		return "", nil
	}
	return secret, err
}

func bearer(r *http.Request) string {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return v
}

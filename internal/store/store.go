// Package store persists the control plane state.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
)

// Organization is a tenant.
type Organization struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Plan     string    `json:"plan"`
	Created  time.Time `json:"created"`
	Settings Settings  `json:"settings"`
}

// Key is an API credential. Only the hash of the secret is stored.
type Key struct {
	ID      string    `json:"id"`
	Org     string    `json:"org,omitempty"` // empty for platform administrators
	Name    string    `json:"name"`
	Role    string    `json:"role"`
	Hash    string    `json:"hash"`
	Created time.Time `json:"created"`
}

// Revision is a past configuration of a cluster.
type Revision struct {
	Revision string        `json:"revision"`
	Author   string        `json:"author"`
	At       time.Time     `json:"at"`
	Config   *model.Config `json:"config"`
}

// Cluster is a set of nodes sharing one configuration.
type Cluster struct {
	Org     string     `json:"org"`
	Name    string     `json:"name"`
	History []Revision `json:"history"` // newest last
}

// Current returns the active revision.
func (c *Cluster) Current() Revision { return c.History[len(c.History)-1] }

// Node is an enrolled load balancer.
type Node struct {
	ID       string    `json:"id"`
	Org      string    `json:"org"`
	Cluster  string    `json:"cluster"`
	Name     string    `json:"name"`
	Serials  []string  `json:"serials"` // certificates currently accepted
	Enrolled time.Time `json:"enrolled"`
}

// Token allows one node to enroll.
type Token struct {
	Hash    string    `json:"hash"`
	Org     string    `json:"org"`
	Cluster string    `json:"cluster"`
	Expires time.Time `json:"expires"`
}

// Event is an audit record.
type Event struct {
	At     time.Time `json:"at"`
	Org    string    `json:"org,omitempty"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
}

// State is everything that changes through administration.
type State struct {
	Organizations map[string]*Organization `json:"organizations"`
	Keys          map[string]*Key          `json:"keys"`     // by secret hash
	Clusters      map[string]*Cluster      `json:"clusters"` // by org/name
	Nodes         map[string]*Node         `json:"nodes"`
	Tokens        map[string]*Token        `json:"tokens"` // by secret hash
	Audit         []Event                  `json:"audit"`
	Alerts        map[string]*Alert        `json:"alerts"`   // active, by key
	History       []Alert                  `json:"history"`  // resolved, newest last
	Invoices      map[string]*Invoice      `json:"invoices"` // by id
	Challenges    map[string]Challenge     `json:"challenges"`
}

// Limits on retained data.
const (
	MaxHistory = 20
	MaxAudit   = 5000
)

// ClusterKey indexes a cluster.
func ClusterKey(org, name string) string { return org + "/" + name }

func (s *State) init() {
	if s.Organizations == nil {
		s.Organizations = map[string]*Organization{}
	}
	if s.Keys == nil {
		s.Keys = map[string]*Key{}
	}
	if s.Clusters == nil {
		s.Clusters = map[string]*Cluster{}
	}
	if s.Nodes == nil {
		s.Nodes = map[string]*Node{}
	}
	if s.Tokens == nil {
		s.Tokens = map[string]*Token{}
	}
	if s.Alerts == nil {
		s.Alerts = map[string]*Alert{}
	}
	if s.Invoices == nil {
		s.Invoices = map[string]*Invoice{}
	}
	if s.Challenges == nil {
		s.Challenges = map[string]Challenge{}
	}
}

// Record appends an audit event.
func (s *State) Record(e Event) {
	e.At = time.Now().UTC()
	s.Audit = append(s.Audit, e)
	if extra := len(s.Audit) - MaxAudit; extra > 0 {
		s.Audit = append([]Event(nil), s.Audit[extra:]...)
	}
}

func decode(data []byte) (*State, error) {
	s := &State{}
	if len(data) > 0 {
		if err := json.Unmarshal(data, s); err != nil {
			return nil, err
		}
	}
	s.init()
	return s, nil
}

// Report is the last status sent by a node.
type Report struct {
	Status api.NodeStatus `json:"status"`
	Seen   time.Time      `json:"seen"`
}

// Store persists state. View results are shared and must not be modified.
type Store interface {
	View(context.Context) (*State, error)
	// Update applies a change atomically; nothing is saved if it fails.
	Update(context.Context, func(*State) error) error
	// Report saves a node status and adds the requests served since the
	// previous one to the usage of the organization.
	Report(ctx context.Context, org, node string, r Report) error
	Reports(context.Context) (map[string]Report, error)
	// Usage returns requests per month ("2006-01") of an organization.
	Usage(ctx context.Context, org string) (map[string]uint64, error)
	// Samples returns the traffic of the given nodes since a moment.
	Samples(ctx context.Context, nodes []string, since time.Time) ([]Sample, error)
	Close()
}

func served(previous, current uint64) uint64 {
	if current < previous { // the proxy restarted
		return current
	}
	return current - previous
}

type fileData struct {
	State   json.RawMessage              `json:"state"`
	Reports map[string]Report            `json:"reports"`
	Usage   map[string]map[string]uint64 `json:"usage"`
	Samples map[string][]Sample          `json:"samples"` // by node
}

// File stores everything in one file, for a single control plane instance.
type File struct {
	path string
	mu   sync.RWMutex
	data fileData
	view *State
}

// OpenFile loads or creates a file store.
func OpenFile(path string) (*File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f := &File{path: path}
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(raw, &f.data); err != nil {
			return nil, err
		}
	}
	if f.data.Reports == nil {
		f.data.Reports = map[string]Report{}
	}
	if f.data.Usage == nil {
		f.data.Usage = map[string]map[string]uint64{}
	}
	if f.data.Samples == nil {
		f.data.Samples = map[string][]Sample{}
	}
	f.view, err = decode(f.data.State)
	return f, err
}

func (f *File) save() error {
	raw, err := json.Marshal(f.data)
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	h, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = h.Write(raw)
	if err == nil {
		err = h.Sync()
	}
	if cerr := h.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

// View implements Store.
func (f *File) View(context.Context) (*State, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.view, nil
}

// Update implements Store.
func (f *File) Update(_ context.Context, change func(*State) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	next, err := decode(f.data.State)
	if err != nil {
		return err
	}
	if err := change(next); err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	previous := f.data.State
	f.data.State = raw
	if err := f.save(); err != nil {
		f.data.State = previous
		return err
	}
	f.view = next
	return nil
}

// Report implements Store. Reports reach the disk at most with the next write.
func (f *File) Report(_ context.Context, org, node string, r Report) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := served(f.data.Reports[node].Status.Requests, r.Status.Requests); n > 0 {
		if f.data.Usage[org] == nil {
			f.data.Usage[org] = map[string]uint64{}
		}
		f.data.Usage[org][r.Seen.UTC().Format("2006-01")] += n
	}
	f.data.Samples[node] = addSample(f.data.Samples[node], sampleOf(node, f.data.Reports[node], r))
	f.data.Reports[node] = r
	return nil
}

// Reports implements Store.
func (f *File) Reports(context.Context) (map[string]Report, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make(map[string]Report, len(f.data.Reports))
	for k, v := range f.data.Reports {
		out[k] = v
	}
	return out, nil
}

// Usage implements Store.
func (f *File) Usage(_ context.Context, org string) (map[string]uint64, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := map[string]uint64{}
	for k, v := range f.data.Usage[org] {
		out[k] = v
	}
	return out, nil
}

// Samples implements Store.
func (f *File) Samples(_ context.Context, nodes []string, since time.Time) ([]Sample, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var out []Sample
	for _, n := range nodes {
		for _, s := range f.data.Samples[n] {
			if s.Minute >= since.Unix() {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// Flush writes pending reports.
func (f *File) Flush() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.save()
}

// Close implements Store.
func (f *File) Close() { _ = f.Flush() }

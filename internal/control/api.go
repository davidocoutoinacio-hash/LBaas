package control

import (
	"embed"
	"io/fs"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

// Roles, from least to most privileged.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleOwner    = "owner"
	RolePlatform = "platform"
)

var rank = map[string]int{RoleViewer: 1, RoleOperator: 2, RoleOwner: 3, RolePlatform: 4}

// Plan bounds what an organization may create and what it pays per month.
// Zero means unlimited.
type Plan struct {
	Clusters         int    `json:"clusters"`
	Nodes            int    `json:"nodes"`
	Backends         int    `json:"backendsPerCluster"`
	PriceCents       int64  `json:"priceCents"`
	IncludedRequests uint64 `json:"includedRequests"`
	OverageCents     int64  `json:"overageCentsPerMillion"`
}

// Plans lists the available plans.
var Plans = map[string]Plan{
	"free":       {Clusters: 2, Nodes: 3, Backends: 20, IncludedRequests: 1_000_000},
	"pro":        {Clusters: 20, Nodes: 50, Backends: 500, PriceCents: 4900, IncludedRequests: 100_000_000, OverageCents: 40},
	"enterprise": {PriceCents: 49900, IncludedRequests: 2_000_000_000, OverageCents: 20},
}

func exceeds(limit, n int) bool { return limit > 0 && n > limit }

//go:embed web
var webFiles embed.FS

// caller is an authenticated request.
type caller struct {
	key *store.Key
	org string // effective organization
	st  *store.State
}

func (c caller) actor() string { return c.key.ID + " (" + c.key.Name + ")" }

type handler func(w http.ResponseWriter, r *http.Request, c caller) error

// guard authenticates, authorizes and resolves the tenant of a request.
func (s *Server) guard(role string, needOrg bool, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		from := source(r)
		if s.failures.blocked(from) {
			s.fail(w, errorf(http.StatusTooManyRequests, "too many failed attempts"))
			return
		}
		st, err := s.store.View(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		token := bearer(r)
		key := st.Keys[hashSecret(token)]
		if token == "" || key == nil {
			s.failures.fail(from)
			s.fail(w, errorf(http.StatusUnauthorized, "invalid API key"))
			return
		}
		if rank[key.Role] < rank[role] {
			s.fail(w, errorf(http.StatusForbidden, "role %s required", role))
			return
		}
		org := key.Org
		if requested := r.URL.Query().Get("org"); requested != "" {
			if key.Role != RolePlatform && requested != key.Org {
				s.fail(w, errorf(http.StatusForbidden, "no access to that organization"))
				return
			}
			org = requested
		}
		if needOrg && st.Organizations[org] == nil {
			s.fail(w, errorf(http.StatusBadRequest, "unknown organization; platform keys must pass ?org="))
			return
		}
		if err := h(w, r, caller{key: key, org: org, st: st}); err != nil {
			s.fail(w, err)
		}
	}
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

// API returns the management API and dashboard.
func (s *Server) API() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.store.View(r.Context()); err != nil {
			http.Error(w, "store unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /api/v1/me", s.guard(RoleViewer, false, s.me))
	mux.HandleFunc("GET /api/v1/orgs", s.guard(RolePlatform, false, s.listOrgs))
	mux.HandleFunc("POST /api/v1/orgs", s.guard(RolePlatform, false, s.createOrg))
	mux.HandleFunc("PUT /api/v1/orgs/{id}/plan", s.guard(RolePlatform, false, s.setPlan))
	mux.HandleFunc("GET /api/v1/keys", s.guard(RoleOwner, true, s.listKeys))
	mux.HandleFunc("POST /api/v1/keys", s.guard(RoleOwner, true, s.createKey))
	mux.HandleFunc("DELETE /api/v1/keys/{id}", s.guard(RoleOwner, true, s.deleteKey))
	mux.HandleFunc("GET /api/v1/clusters", s.guard(RoleViewer, true, s.listClusters))
	mux.HandleFunc("GET /api/v1/clusters/{name}", s.guard(RoleViewer, true, s.getCluster))
	mux.HandleFunc("PUT /api/v1/clusters/{name}/config", s.guard(RoleOperator, true, s.putConfig))
	mux.HandleFunc("POST /api/v1/clusters/{name}/rollback", s.guard(RoleOperator, true, s.rollback))
	mux.HandleFunc("DELETE /api/v1/clusters/{name}", s.guard(RoleOwner, true, s.deleteCluster))
	mux.HandleFunc("POST /api/v1/clusters/{name}/tokens", s.guard(RoleOwner, true, s.createToken))
	mux.HandleFunc("GET /api/v1/nodes", s.guard(RoleViewer, true, s.listNodes))
	mux.HandleFunc("DELETE /api/v1/nodes/{id}", s.guard(RoleOwner, true, s.deleteNode))
	mux.HandleFunc("GET /api/v1/audit", s.guard(RoleOwner, true, s.audit))
	mux.HandleFunc("GET /api/v1/usage", s.guard(RoleViewer, true, s.usage))
	mux.HandleFunc("GET /api/v1/analytics", s.guard(RoleViewer, true, s.analytics))
	mux.HandleFunc("GET /api/v1/reports/traffic.csv", s.guard(RoleViewer, true, s.report))
	mux.HandleFunc("GET /api/v1/alerts", s.guard(RoleViewer, true, s.alerts))
	mux.HandleFunc("GET /api/v1/settings", s.guard(RoleOwner, true, s.getSettings))
	mux.HandleFunc("PUT /api/v1/settings", s.guard(RoleOwner, true, s.putSettings))
	mux.HandleFunc("GET /api/v1/billing", s.guard(RoleOwner, true, s.billing))
	mux.HandleFunc("POST /api/v1/billing/close", s.guard(RolePlatform, false, s.closeMonth))
	mux.HandleFunc("PUT /api/v1/billing/invoices/{id}", s.guard(RolePlatform, false, s.setInvoice))
	mux.HandleFunc("POST /api/v1/billing/invoices/{id}/checkout", s.guard(RoleOwner, true, s.checkout))
	mux.HandleFunc("POST /billing/stripe/webhook", s.paymentWebhook)
	mux.HandleFunc("GET /api/v1/marketplace", s.guard(RoleViewer, true, s.marketplace))
	mux.HandleFunc("POST /api/v1/marketplace/{id}/install", s.guard(RoleOperator, true, s.installExtension))
	sub, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /", http.FileServerFS(sub))
	return secureHeaders(mux)
}

func (s *Server) me(w http.ResponseWriter, _ *http.Request, c caller) error {
	respond(w, http.StatusOK, map[string]any{"name": c.key.Name, "role": c.key.Role, "org": c.org, "organization": c.st.Organizations[c.org]})
	return nil
}

func (s *Server) listOrgs(w http.ResponseWriter, _ *http.Request, c caller) error {
	out := []*store.Organization{}
	for _, o := range c.st.Organizations {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	respond(w, http.StatusOK, out)
	return nil
}

func (s *Server) createOrg(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct{ Name, Plan string }
	if err := readJSON(w, r, 4096, &in); err != nil {
		return err
	}
	if in.Plan == "" {
		in.Plan = "free"
	}
	if err := validName("organization", in.Name); err != nil {
		return err
	}
	if _, ok := Plans[in.Plan]; !ok {
		return errorf(http.StatusBadRequest, "unknown plan")
	}
	org := &store.Organization{ID: newID("org"), Name: in.Name, Plan: in.Plan, Created: time.Now().UTC()}
	err := s.store.Update(r.Context(), func(st *store.State) error {
		for _, o := range st.Organizations {
			if o.Name == in.Name {
				return errorf(http.StatusConflict, "organization already exists")
			}
		}
		st.Organizations[org.ID] = org
		st.Record(store.Event{Org: org.ID, Actor: c.actor(), Action: "org.create", Target: in.Name})
		return nil
	})
	if err != nil {
		return err
	}
	respond(w, http.StatusCreated, org)
	return nil
}

func (s *Server) setPlan(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct{ Plan string }
	if err := readJSON(w, r, 4096, &in); err != nil {
		return err
	}
	if _, ok := Plans[in.Plan]; !ok {
		return errorf(http.StatusBadRequest, "unknown plan")
	}
	id := r.PathValue("id")
	err := s.store.Update(r.Context(), func(st *store.State) error {
		o := st.Organizations[id]
		if o == nil {
			return errorf(http.StatusNotFound, "organization not found")
		}
		o.Plan = in.Plan
		st.Record(store.Event{Org: id, Actor: c.actor(), Action: "org.plan", Target: in.Plan})
		return nil
	})
	if err != nil {
		return err
	}
	respond(w, http.StatusOK, map[string]string{"plan": in.Plan})
	return nil
}

type keyView struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Role    string    `json:"role"`
	Created time.Time `json:"created"`
}

func (s *Server) listKeys(w http.ResponseWriter, _ *http.Request, c caller) error {
	out := []keyView{}
	for _, k := range c.st.Keys {
		if k.Org == c.org {
			out = append(out, keyView{k.ID, k.Name, k.Role, k.Created})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	respond(w, http.StatusOK, out)
	return nil
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct{ Name, Role string }
	if err := readJSON(w, r, 4096, &in); err != nil {
		return err
	}
	if err := validName("key", in.Name); err != nil {
		return err
	}
	if rank[in.Role] == 0 || in.Role == RolePlatform {
		return errorf(http.StatusBadRequest, "role must be viewer, operator or owner")
	}
	secret := "ohk_" + randomString(32)
	k := &store.Key{ID: newID("key"), Org: c.org, Name: in.Name, Role: in.Role, Hash: hashSecret(secret), Created: time.Now().UTC()}
	err := s.store.Update(r.Context(), func(st *store.State) error {
		st.Keys[k.Hash] = k
		st.Record(store.Event{Org: c.org, Actor: c.actor(), Action: "key.create", Target: k.ID + " " + k.Role})
		return nil
	})
	if err != nil {
		return err
	}
	// The secret is shown only here.
	respond(w, http.StatusCreated, map[string]string{"id": k.ID, "secret": secret})
	return nil
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request, c caller) error {
	id := r.PathValue("id")
	err := s.store.Update(r.Context(), func(st *store.State) error {
		for hash, k := range st.Keys {
			if k.ID == id && k.Org == c.org {
				delete(st.Keys, hash)
				st.Record(store.Event{Org: c.org, Actor: c.actor(), Action: "key.delete", Target: id})
				return nil
			}
		}
		return errorf(http.StatusNotFound, "key not found")
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func findCluster(st *store.State, org, name string) (*store.Cluster, error) {
	cl := st.Clusters[store.ClusterKey(org, name)]
	if cl == nil {
		return nil, errorf(http.StatusNotFound, "cluster not found")
	}
	return cl, nil
}

func (s *Server) listClusters(w http.ResponseWriter, _ *http.Request, c caller) error {
	type item struct {
		Name     string    `json:"name"`
		Revision string    `json:"revision"`
		Updated  time.Time `json:"updated"`
	}
	out := []item{}
	for _, cl := range c.st.Clusters {
		if cl.Org == c.org {
			cur := cl.Current()
			out = append(out, item{cl.Name, cur.Revision, cur.At})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	respond(w, http.StatusOK, out)
	return nil
}

func (s *Server) getCluster(w http.ResponseWriter, r *http.Request, c caller) error {
	cl, err := findCluster(c.st, c.org, r.PathValue("name"))
	if err != nil {
		return err
	}
	history := []map[string]any{}
	for _, h := range slices.Backward(cl.History) {
		history = append(history, map[string]any{"revision": h.Revision, "author": h.Author, "at": h.At})
	}
	cur := cl.Current()
	respond(w, http.StatusOK, map[string]any{"name": cl.Name, "revision": cur.Revision, "config": cur.Config, "history": history})
	return nil
}

// checkTenantConfig applies the rules that protect a managed environment.
func (s *Server) checkTenantConfig(c *model.Config) error {
	for _, p := range c.Pools {
		for _, b := range p.Backends {
			host, _, err := model.SplitAddress(b.Address)
			if err != nil {
				return errorf(http.StatusUnprocessableEntity, "%v", err)
			}
			lower := strings.ToLower(strings.TrimSuffix(host, "."))
			loopback := lower == "localhost" || strings.HasSuffix(lower, ".localhost")
			if ip, err := netip.ParseAddr(host); err == nil {
				ip = ip.Unmap()
				loopback = ip.IsLoopback()
				if ip.IsLinkLocalUnicast() || ip == netip.MustParseAddr("fd00:ec2::254") {
					return errorf(http.StatusUnprocessableEntity, "backend %s: link-local and metadata addresses are not allowed", b.Name)
				}
			} else if lower == "metadata.google.internal" {
				return errorf(http.StatusUnprocessableEntity, "backend %s: metadata addresses are not allowed", b.Name)
			}
			if loopback && !s.AllowLoopback {
				return errorf(http.StatusUnprocessableEntity, "backend %s: loopback addresses are disabled on this control plane", b.Name)
			}
		}
	}
	return nil
}

func (s *Server) install(r *http.Request, c caller, name string, cfg *model.Config, ifMatch, action string) (string, error) {
	if err := s.checkTenantConfig(cfg); err != nil {
		return "", err
	}
	rev := cfg.Revision()
	err := s.store.Update(r.Context(), func(st *store.State) error {
		org := st.Organizations[c.org]
		if org == nil {
			return errorf(http.StatusNotFound, "organization not found")
		}
		plan := Plans[org.Plan]
		total := 0
		for _, p := range cfg.Pools {
			total += len(p.Backends)
		}
		if exceeds(plan.Backends, total) {
			return errorf(http.StatusPaymentRequired, "plan %s allows %d backends per cluster", org.Plan, plan.Backends)
		}
		key := store.ClusterKey(c.org, name)
		cl := st.Clusters[key]
		if cl == nil {
			if ifMatch != "" {
				return errorf(http.StatusConflict, "cluster does not exist yet")
			}
			count := 1
			for _, other := range st.Clusters {
				if other.Org == c.org {
					count++
				}
			}
			if exceeds(plan.Clusters, count) {
				return errorf(http.StatusPaymentRequired, "plan %s allows %d clusters", org.Plan, plan.Clusters)
			}
			cl = &store.Cluster{Org: c.org, Name: name}
			st.Clusters[key] = cl
		} else if ifMatch != "" && cl.Current().Revision != ifMatch {
			return errorf(http.StatusConflict, "configuration changed; current revision is %s", cl.Current().Revision)
		}
		cl.History = append(cl.History, store.Revision{Revision: rev, Author: c.actor(), At: time.Now().UTC(), Config: cfg})
		if extra := len(cl.History) - store.MaxHistory; extra > 0 {
			cl.History = cl.History[extra:]
		}
		st.Record(store.Event{Org: c.org, Actor: c.actor(), Action: action, Target: name + "@" + rev})
		return nil
	})
	return rev, err
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request, c caller) error {
	name := r.PathValue("name")
	if err := validName("cluster", name); err != nil {
		return err
	}
	data, err := readBody(w, r, model.MaxDocumentSize)
	if err != nil {
		return err
	}
	cfg, err := model.Parse(data)
	if err != nil {
		return errorf(http.StatusUnprocessableEntity, "%v", err)
	}
	rev, err := s.install(r, c, name, cfg, r.Header.Get("If-Match"), "cluster.apply")
	if err != nil {
		return err
	}
	respond(w, http.StatusOK, map[string]string{"revision": rev})
	return nil
}

func (s *Server) rollback(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct{ Revision string }
	if err := readJSON(w, r, 4096, &in); err != nil {
		return err
	}
	cl, err := findCluster(c.st, c.org, r.PathValue("name"))
	if err != nil {
		return err
	}
	for _, h := range slices.Backward(cl.History) {
		if h.Revision == in.Revision {
			rev, err := s.install(r, c, cl.Name, h.Config.Clone(), "", "cluster.rollback")
			if err != nil {
				return err
			}
			respond(w, http.StatusOK, map[string]string{"revision": rev})
			return nil
		}
	}
	return errorf(http.StatusNotFound, "revision not found")
}

func (s *Server) deleteCluster(w http.ResponseWriter, r *http.Request, c caller) error {
	name := r.PathValue("name")
	err := s.store.Update(r.Context(), func(st *store.State) error {
		if _, err := findCluster(st, c.org, name); err != nil {
			return err
		}
		for _, n := range st.Nodes {
			if n.Org == c.org && n.Cluster == name {
				return errorf(http.StatusConflict, "remove the nodes of the cluster first")
			}
		}
		delete(st.Clusters, store.ClusterKey(c.org, name))
		for h, t := range st.Tokens {
			if t.Org == c.org && t.Cluster == name {
				delete(st.Tokens, h)
			}
		}
		st.Record(store.Event{Org: c.org, Actor: c.actor(), Action: "cluster.delete", Target: name})
		return nil
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct {
		TTLSeconds int `json:"ttlSeconds"`
	}
	if err := readJSON(w, r, 4096, &in); err != nil {
		return err
	}
	if in.TTLSeconds == 0 {
		in.TTLSeconds = 3600
	}
	if in.TTLSeconds < 60 || in.TTLSeconds > 86400 {
		return errorf(http.StatusBadRequest, "ttlSeconds must be between 60 and 86400")
	}
	name := r.PathValue("name")
	secret := "oht_" + randomString(32)
	expires := time.Now().Add(time.Duration(in.TTLSeconds) * time.Second).UTC()
	err := s.store.Update(r.Context(), func(st *store.State) error {
		if _, err := findCluster(st, c.org, name); err != nil {
			return err
		}
		for h, t := range st.Tokens {
			if time.Now().After(t.Expires) {
				delete(st.Tokens, h)
			}
		}
		st.Tokens[hashSecret(secret)] = &store.Token{Hash: hashSecret(secret), Org: c.org, Cluster: name, Expires: expires}
		st.Record(store.Event{Org: c.org, Actor: c.actor(), Action: "token.create", Target: name})
		return nil
	})
	if err != nil {
		return err
	}
	respond(w, http.StatusCreated, map[string]any{"token": secret + "." + s.fingerprint(), "expires": expires})
	return nil
}

type nodeView struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Cluster  string          `json:"cluster"`
	Online   bool            `json:"online"`
	InSync   bool            `json:"inSync"`
	Enrolled time.Time       `json:"enrolled"`
	Seen     *time.Time      `json:"lastSeen,omitempty"`
	Status   *api.NodeStatus `json:"status,omitempty"`
}

const offlineAfter = 35 * time.Second

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request, c caller) error {
	reports, err := s.store.Reports(r.Context())
	if err != nil {
		return err
	}
	out := []nodeView{}
	for _, n := range c.st.Nodes {
		if n.Org != c.org {
			continue
		}
		v := nodeView{ID: n.ID, Name: n.Name, Cluster: n.Cluster, Enrolled: n.Enrolled}
		if rep, ok := reports[n.ID]; ok {
			v.Seen, v.Status = &rep.Seen, &rep.Status
			v.Online = time.Since(rep.Seen) < offlineAfter
			if cl := c.st.Clusters[store.ClusterKey(n.Org, n.Cluster)]; cl != nil {
				v.InSync = cl.Current().Revision == rep.Status.Revision
			}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	respond(w, http.StatusOK, out)
	return nil
}

func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request, c caller) error {
	id := r.PathValue("id")
	err := s.store.Update(r.Context(), func(st *store.State) error {
		n := st.Nodes[id]
		if n == nil || n.Org != c.org {
			return errorf(http.StatusNotFound, "node not found")
		}
		delete(st.Nodes, id)
		st.Record(store.Event{Org: c.org, Actor: c.actor(), Action: "node.revoke", Target: id})
		return nil
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) audit(w http.ResponseWriter, _ *http.Request, c caller) error {
	out := []store.Event{}
	for _, e := range slices.Backward(c.st.Audit) {
		if e.Org == c.org && len(out) < 200 {
			out = append(out, e)
		}
	}
	respond(w, http.StatusOK, out)
	return nil
}

func (s *Server) usage(w http.ResponseWriter, r *http.Request, c caller) error {
	months, err := s.store.Usage(r.Context(), c.org)
	if err != nil {
		return err
	}
	plan := c.st.Organizations[c.org].Plan
	respond(w, http.StatusOK, map[string]any{"plan": plan, "limits": Plans[plan], "requestsByMonth": months})
	return nil
}

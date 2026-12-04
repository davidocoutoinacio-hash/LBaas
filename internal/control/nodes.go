package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/pki"
	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

func (s *Server) fingerprint() string { return pki.Fingerprint(s.ca.Cert.Raw) }

// TLSConfig returns the server settings of a listener. With clients set, node
// certificates are verified when presented; handlers require them.
func (s *Server) TLSConfig(names []string, clients bool) (*tls.Config, error) {
	var (
		mu    sync.Mutex
		cert  *tls.Certificate
		until time.Time
	)
	get := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if cert == nil || time.Now().After(until) {
			c, err := s.ca.Server(names)
			if err != nil {
				return nil, err
			}
			cert, until = c, time.Now().Add(30*24*time.Hour)
		}
		return cert, nil
	}
	if _, err := get(nil); err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: get}
	if clients {
		pool := x509.NewCertPool()
		pool.AddCert(s.ca.Cert)
		cfg.MinVersion, cfg.ClientCAs, cfg.ClientAuth = tls.VersionTLS13, pool, tls.VerifyClientCertIfGiven
	}
	return cfg, nil
}

type nodeHandler func(w http.ResponseWriter, r *http.Request, n store.Node, serial string) error

func identify(st *store.State, id, serial string) (store.Node, error) {
	n := st.Nodes[id]
	if n == nil || !slices.Contains(n.Serials, serial) {
		return store.Node{}, errorf(http.StatusForbidden, "node is not enrolled or was revoked")
	}
	return *n, nil
}

// node requires a verified client certificate of an enrolled node.
func (s *Server) node(h nodeHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			s.fail(w, errorf(http.StatusUnauthorized, "client certificate required"))
			return
		}
		leaf := r.TLS.VerifiedChains[0][0]
		st, err := s.store.View(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		n, err := identify(st, leaf.Subject.CommonName, leaf.SerialNumber.String())
		if err == nil {
			err = h(w, r, n, leaf.SerialNumber.String())
		}
		if err != nil {
			s.fail(w, err)
		}
	}
}

// Nodes returns the API used by agents.
func (s *Server) Nodes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /agent/v1/enroll", s.enroll)
	mux.HandleFunc("GET /agent/v1/config", s.node(s.nodeConfig))
	mux.HandleFunc("POST /agent/v1/status", s.node(s.nodeStatus))
	mux.HandleFunc("POST /agent/v1/renew", s.node(s.renew))
	mux.HandleFunc("POST /agent/v1/challenge", s.node(s.putChallenge))
	mux.HandleFunc("GET /agent/v1/challenge/{token}", s.node(s.getChallenge))
	return mux
}

// EnrollRequest is sent by a new node.
type EnrollRequest struct {
	Token string `json:"token"`
	Name  string `json:"name"`
	CSR   string `json:"csr"`
}

// EnrollResponse carries the node identity.
type EnrollResponse struct {
	NodeID      string `json:"nodeId"`
	Certificate string `json:"certificate"`
	CA          string `json:"ca"`
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	from := source(r)
	if s.failures.blocked(from) {
		s.fail(w, errorf(http.StatusTooManyRequests, "too many failed attempts"))
		return
	}
	var in EnrollRequest
	if err := readJSON(w, r, 16<<10, &in); err != nil {
		s.fail(w, err)
		return
	}
	if err := validName("node", in.Name); err != nil {
		s.fail(w, err)
		return
	}
	id := newID("node")
	cert, serial, err := s.ca.SignNode([]byte(in.CSR), id)
	if err != nil {
		s.fail(w, errorf(http.StatusBadRequest, "%v", err))
		return
	}
	err = s.store.Update(r.Context(), func(st *store.State) error {
		hash := hashSecret(in.Token)
		t := st.Tokens[hash]
		if t == nil || time.Now().After(t.Expires) {
			return errorf(http.StatusUnauthorized, "invalid or expired join token")
		}
		org := st.Organizations[t.Org]
		if org == nil {
			return errorf(http.StatusUnauthorized, "invalid or expired join token")
		}
		count := 1
		for _, n := range st.Nodes {
			if n.Org == t.Org {
				count++
			}
		}
		if plan := Plans[org.Plan]; exceeds(plan.Nodes, count) {
			return errorf(http.StatusPaymentRequired, "plan %s allows %d nodes", org.Plan, plan.Nodes)
		}
		delete(st.Tokens, hash) // single use
		st.Nodes[id] = &store.Node{ID: id, Org: t.Org, Cluster: t.Cluster, Name: in.Name, Serials: []string{serial}, Enrolled: time.Now().UTC()}
		st.Record(store.Event{Org: t.Org, Actor: id, Action: "node.enroll", Target: t.Cluster + "/" + in.Name})
		return nil
	})
	if err != nil {
		if he, ok := err.(*httpError); ok && he.status == http.StatusUnauthorized {
			s.failures.fail(from)
		}
		s.fail(w, err)
		return
	}
	respond(w, http.StatusCreated, EnrollResponse{NodeID: id, Certificate: string(cert), CA: string(s.ca.PEM)})
}

// nodeConfig answers as soon as the cluster revision differs from the one the
// node reports, or with 304 after the poll timeout.
func (s *Server) nodeConfig(w http.ResponseWriter, r *http.Request, n store.Node, serial string) error {
	known := r.URL.Query().Get("revision")
	ctx, cancel := context.WithTimeout(r.Context(), s.PollTimeout)
	defer cancel()
	tick := time.NewTicker(s.PollInterval)
	defer tick.Stop()
	for {
		st, err := s.store.View(r.Context())
		if err != nil {
			return err
		}
		// Revocation takes effect on requests already waiting.
		if _, err := identify(st, n.ID, serial); err != nil {
			return err
		}
		if cl := st.Clusters[store.ClusterKey(n.Org, n.Cluster)]; cl != nil {
			if cur := cl.Current(); cur.Revision != known {
				respond(w, http.StatusOK, api.ConfigDocument{Revision: cur.Revision, Managed: true, Config: cur.Config})
				return nil
			}
		}
		select {
		case <-ctx.Done():
			w.WriteHeader(http.StatusNotModified)
			return nil
		case <-tick.C:
		}
	}
}

func (s *Server) nodeStatus(w http.ResponseWriter, r *http.Request, n store.Node, _ string) error {
	var st api.NodeStatus
	if err := readJSON(w, r, 4<<20, &st); err != nil {
		return err
	}
	if len(st.Location.Region) > 64 || len(st.Location.Provider) > 64 || len(st.Traffic.Latency) > len(api.LatencyBounds)+1 || len(st.Certificates) > 1000 {
		return errorf(http.StatusBadRequest, "status exceeds the limits")
	}
	if err := s.store.Report(r.Context(), n.Org, n.ID, store.Report{Status: st, Seen: time.Now().UTC()}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) renew(w http.ResponseWriter, r *http.Request, n store.Node, current string) error {
	var in struct{ CSR string }
	if err := readJSON(w, r, 16<<10, &in); err != nil {
		return err
	}
	cert, serial, err := s.ca.SignNode([]byte(in.CSR), n.ID)
	if err != nil {
		return errorf(http.StatusBadRequest, "%v", err)
	}
	err = s.store.Update(r.Context(), func(st *store.State) error {
		node := st.Nodes[n.ID]
		if node == nil {
			return errorf(http.StatusForbidden, "node was revoked")
		}
		// The old certificate stays valid until the node uses the new one, in
		// case this response is lost.
		node.Serials = []string{current, serial}
		return nil
	})
	if err != nil {
		return err
	}
	respond(w, http.StatusOK, EnrollResponse{NodeID: n.ID, Certificate: string(cert), CA: string(s.ca.PEM)})
	return nil
}

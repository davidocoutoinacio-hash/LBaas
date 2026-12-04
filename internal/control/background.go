package control

import (
	"context"
	"net/http"
	"regexp"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

// Run performs periodic work until ctx ends: alerts and monthly invoicing.
func (s *Server) Run(ctx context.Context) {
	tick := time.NewTicker(s.EvaluateEvery)
	defer tick.Stop()
	closed := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if err := s.Evaluate(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("alert evaluation failed", "error", err)
		}
		// A day of grace lets late reports arrive.
		if month := previousMonth(time.Now()); month != closed && time.Now().UTC().Day() > 1 {
			if n, err := s.CloseMonth(ctx, month); err != nil {
				s.log.Error("invoicing failed", "month", month, "error", err)
			} else {
				closed = month
				if n > 0 {
					s.log.Info("invoices issued", "month", month, "count", n)
				}
			}
		}
	}
}

// ACME HTTP-01 answers are shared between the nodes of a cluster, since the
// certificate authority may reach any of them.
var challengeToken = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

const (
	challengeTTL  = 10 * time.Minute
	maxChallenges = 100 // per cluster
)

func challengeKey(n store.Node, token string) string { return n.Org + "/" + n.Cluster + "/" + token }

func (s *Server) putChallenge(w http.ResponseWriter, r *http.Request, n store.Node, _ string) error {
	var in struct{ Token, Response string }
	if err := readJSON(w, r, 4096, &in); err != nil {
		return err
	}
	if !challengeToken.MatchString(in.Token) || len(in.Response) < len(in.Token) || len(in.Response) > 512 {
		return errorf(http.StatusBadRequest, "invalid challenge")
	}
	err := s.store.Update(r.Context(), func(st *store.State) error {
		now, mine := time.Now(), 0
		prefix := challengeKey(n, "")
		for k, c := range st.Challenges {
			if now.After(c.Expires) {
				delete(st.Challenges, k)
			} else if len(k) > len(prefix) && k[:len(prefix)] == prefix {
				mine++
			}
		}
		if mine >= maxChallenges {
			return errorf(http.StatusTooManyRequests, "too many pending challenges")
		}
		st.Challenges[challengeKey(n, in.Token)] = store.Challenge{Response: in.Response, Expires: now.Add(challengeTTL).UTC()}
		return nil
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) getChallenge(w http.ResponseWriter, r *http.Request, n store.Node, _ string) error {
	st, err := s.store.View(r.Context())
	if err != nil {
		return err
	}
	c, ok := st.Challenges[challengeKey(n, r.PathValue("token"))]
	if !ok || time.Now().After(c.Expires) {
		return errorf(http.StatusNotFound, "unknown challenge")
	}
	respond(w, http.StatusOK, map[string]string{"response": c.Response})
	return nil
}

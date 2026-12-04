package control

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

const certificateWarning = 14 * 24 * time.Hour

// conditions lists what is currently wrong in an organization.
func (s *Server) conditions(ctx context.Context, st *store.State, org *store.Organization, now time.Time) (map[string]store.Alert, error) {
	reports, err := s.store.Reports(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]store.Alert{}
	add := func(kind, severity, target, message string) {
		key := org.ID + "/" + kind + "/" + target
		out[key] = store.Alert{Key: key, Org: org.ID, Kind: kind, Severity: severity, Target: target, Message: message}
	}
	for id, n := range st.Nodes {
		if n.Org != org.ID {
			continue
		}
		rep, ok := reports[id]
		if !ok {
			continue
		}
		name := n.Cluster + "/" + n.Name
		if now.Sub(rep.Seen) > offlineAfter {
			add("node.offline", "critical", name, "nó sem contato desde "+rep.Seen.UTC().Format(time.RFC3339))
			continue
		}
		if !rep.Status.ProxyReady {
			add("proxy.down", "critical", name, "o proxy do nó não está pronto")
		}
		if rep.Status.LastError != "" {
			add("config.error", "warning", name, rep.Status.LastError)
		}
		for _, p := range rep.Status.Pools {
			up := 0
			for _, b := range p.Backends {
				if b.Healthy {
					up++
				} else if !b.Draining {
					add("backend.down", "warning", name+"/"+p.Name+"/"+b.Name, "backend fora do balanceamento")
				}
			}
			if up == 0 && len(p.Backends) > 0 {
				add("pool.down", "critical", name+"/"+p.Name, "nenhum backend saudável no pool")
			}
			if p.Signal != nil && p.Signal.Anomaly {
				add("traffic.anomaly", "warning", name+"/"+p.Name, fmt.Sprintf("taxa de erros anormal: %.1f%%", p.Signal.ErrorRate*100))
			}
		}
		for _, c := range rep.Status.Certificates {
			if left := c.NotAfter.Sub(now); left < certificateWarning {
				severity := "warning"
				if left <= 0 {
					severity = "critical"
				}
				add("certificate.expiry", severity, name+"/"+strings.Join(c.Domains, ","), "certificado expira em "+c.NotAfter.UTC().Format("2006-01-02"))
			}
		}
	}
	a, err := s.analyze(ctx, st, org.ID, "", ranges["15m"], now)
	if err != nil {
		return nil, err
	}
	if a.Totals.Requests >= 100 && a.Totals.ErrorRate > 0.05 {
		add("errors.high", "critical", org.Name, fmt.Sprintf("%.1f%% de erros 5xx nos últimos 15 minutos", a.Totals.ErrorRate*100))
	}
	for _, p := range a.Pools {
		if p.Recommended > 0 && p.Recommended != p.Healthy {
			add("scale.recommendation", "info", p.Cluster+"/"+p.Name,
				fmt.Sprintf("demanda de %.0f req/s (previsão %.0f): recomendados %d backends, há %d", p.RPS, p.Forecast, p.Recommended, p.Healthy))
		}
	}
	if plan := Plans[org.Plan]; plan.IncludedRequests > 0 {
		months, err := s.store.Usage(ctx, org.ID)
		if err != nil {
			return nil, err
		}
		if used := months[now.UTC().Format("2006-01")]; used*10 >= plan.IncludedRequests*8 {
			add("quota.requests", "warning", org.Name, fmt.Sprintf("%d%% das requisições incluídas no plano", used*100/plan.IncludedRequests))
		}
	}
	return out, nil
}

// notification is delivered to the webhook of an organization.
type notification struct {
	Event string      `json:"event"` // alert.opened or alert.resolved
	Alert store.Alert `json:"alert"`
}

// Evaluate opens and resolves alerts. The state transition happens inside a
// store update, so replicas sharing a database notify only once.
func (s *Server) Evaluate(ctx context.Context) error {
	st, err := s.store.View(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	current := map[string]map[string]store.Alert{}
	changed := false
	for id, org := range st.Organizations {
		c, err := s.conditions(ctx, st, org, now)
		if err != nil {
			return err
		}
		current[id] = c
		for key := range c {
			changed = changed || st.Alerts[key] == nil
		}
	}
	for key, a := range st.Alerts {
		_, still := current[a.Org][key]
		changed = changed || !still
	}
	if !changed {
		return nil
	}
	var outbox []notification
	err = s.store.Update(ctx, func(st *store.State) error {
		outbox = nil
		for key, a := range st.Alerts {
			if _, still := current[a.Org][key]; !still {
				done := *a
				done.Resolved = &now
				delete(st.Alerts, key)
				st.History = append(st.History, done)
				outbox = append(outbox, notification{"alert.resolved", done})
			}
		}
		for org, c := range current {
			if st.Organizations[org] == nil {
				continue
			}
			for key, a := range c {
				if st.Alerts[key] == nil {
					a.Since = now
					st.Alerts[key] = &a
					outbox = append(outbox, notification{"alert.opened", a})
				}
			}
		}
		kept := map[string]int{}
		var history []store.Alert
		for _, a := range slices.Backward(st.History) {
			if kept[a.Org]++; kept[a.Org] <= store.MaxResolvedAlerts {
				history = append(history, a)
			}
		}
		slices.Reverse(history)
		st.History = history
		return nil
	})
	if err != nil {
		return err
	}
	st, err = s.store.View(ctx)
	if err != nil {
		return err
	}
	for _, n := range outbox {
		if org := st.Organizations[n.Alert.Org]; org != nil && org.Settings.WebhookURL != "" {
			if err := s.notify(ctx, org.Settings, n); err != nil {
				s.log.Warn("webhook not delivered", "org", org.ID, "error", err)
			}
		}
	}
	return nil
}

// publicOnly refuses connections to addresses a tenant must not reach.
func (s *Server) publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	ip = ip.Unmap()
	if s.AllowPrivateWebhooks {
		if ip.IsLinkLocalUnicast() {
			return fmt.Errorf("address %s is not allowed", ip)
		}
		return nil
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return fmt.Errorf("address %s is not public", ip)
	}
	return nil
}

func validWebhook(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(raw) > 2048 {
		return errorf(http.StatusBadRequest, "webhook must be an https URL without credentials")
	}
	return nil
}

// notify posts a signed event to a webhook.
func (s *Server) notify(ctx context.Context, settings store.Settings, n notification) error {
	body, err := json.Marshal(n)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, settings.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(settings.WebhookSecret))
	mac.Write([]byte(stamp + "."))
	mac.Write(body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("OctoHorse-Signature", "t="+stamp+",v1="+hex.EncodeToString(mac.Sum(nil)))
	client := s.WebhookClient
	if client == nil {
		// The address is checked after resolution, which defeats DNS tricks,
		// and redirects are not followed.
		client = &http.Client{
			Transport:     &http.Transport{DialContext: (&net.Dialer{Control: s.publicOnly}).DialContext, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("webhook answered %s", res.Status)
	}
	return nil
}

func (s *Server) alerts(w http.ResponseWriter, _ *http.Request, c caller) error {
	active, resolved := []store.Alert{}, []store.Alert{}
	for _, a := range c.st.Alerts {
		if a.Org == c.org {
			active = append(active, *a)
		}
	}
	weight := map[string]int{"critical": 0, "warning": 1, "info": 2}
	sort.Slice(active, func(i, j int) bool {
		if weight[active[i].Severity] != weight[active[j].Severity] {
			return weight[active[i].Severity] < weight[active[j].Severity]
		}
		return active[i].Key < active[j].Key
	})
	for _, a := range slices.Backward(c.st.History) {
		if a.Org == c.org && len(resolved) < 50 {
			resolved = append(resolved, a)
		}
	}
	respond(w, http.StatusOK, map[string]any{"active": active, "resolved": resolved})
	return nil
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request, c caller) error {
	st := c.st.Organizations[c.org].Settings
	respond(w, http.StatusOK, map[string]any{"webhookUrl": st.WebhookURL, "billingEmail": st.BillingEmail, "webhookConfigured": st.WebhookURL != ""})
	return nil
}

// putSettings stores preferences. A new signing secret is returned once
// whenever the webhook address changes.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct{ WebhookURL, BillingEmail string }
	if err := readJSON(w, r, 4096, &in); err != nil {
		return err
	}
	if in.WebhookURL != "" {
		if err := validWebhook(in.WebhookURL); err != nil {
			return err
		}
	}
	if len(in.BillingEmail) > 254 || (in.BillingEmail != "" && !strings.Contains(in.BillingEmail, "@")) {
		return errorf(http.StatusBadRequest, "invalid billing e-mail")
	}
	secret := ""
	err := s.store.Update(r.Context(), func(st *store.State) error {
		o := st.Organizations[c.org]
		if o == nil {
			return errorf(http.StatusNotFound, "organization not found")
		}
		secret = ""
		if in.WebhookURL != o.Settings.WebhookURL {
			o.Settings.WebhookSecret = ""
			if in.WebhookURL != "" {
				secret = "ohs_" + randomString(32)
				o.Settings.WebhookSecret = secret
			}
		}
		o.Settings.WebhookURL, o.Settings.BillingEmail = in.WebhookURL, in.BillingEmail
		st.Record(store.Event{Org: c.org, Actor: c.actor(), Action: "settings.update", Target: c.org})
		return nil
	})
	if err != nil {
		return err
	}
	respond(w, http.StatusOK, map[string]string{"webhookSecret": secret})
	return nil
}

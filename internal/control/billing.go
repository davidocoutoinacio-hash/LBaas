package control

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

// Payments configures the optional card payment gateway (Stripe Checkout).
// Without a secret key invoices are settled manually.
type Payments struct {
	SecretKey     string
	WebhookSecret string
	PublicURL     string // where the dashboard is reached, for return links
	BaseURL       string // gateway API, overridden in tests
	Client        *http.Client
}

// invoice computes the charges of a month. It returns nil when nothing is due.
func invoice(org *store.Organization, month, currency string, requests uint64, now time.Time) *store.Invoice {
	plan := Plans[org.Plan]
	in := &store.Invoice{ID: newID("inv"), Org: org.ID, Month: month, Plan: org.Plan, Requests: requests, Currency: currency, Status: "open", Issued: now}
	add := func(description string, cents int64) {
		if cents > 0 {
			in.Lines = append(in.Lines, store.InvoiceLine{Description: description, Cents: cents})
			in.Total += cents
		}
	}
	add("Assinatura do plano "+org.Plan, plan.PriceCents)
	if plan.IncludedRequests > 0 && requests > plan.IncludedRequests {
		millions := (requests - plan.IncludedRequests + 999_999) / 1_000_000
		add(fmt.Sprintf("%d milhão(ões) de requisições excedentes", millions), int64(millions)*plan.OverageCents)
	}
	if in.Total == 0 {
		return nil
	}
	return in
}

func previousMonth(now time.Time) string {
	y, m, _ := now.UTC().Date()
	return time.Date(y, m-1, 1, 0, 0, 0, 0, time.UTC).Format("2006-01")
}

// CloseMonth issues the missing invoices of a finished month.
func (s *Server) CloseMonth(ctx context.Context, month string) (int, error) {
	first, err := time.Parse("2006-01", month)
	if err != nil {
		return 0, errorf(http.StatusBadRequest, "month must be YYYY-MM")
	}
	now := time.Now().UTC()
	if first.AddDate(0, 1, 0).After(now) {
		return 0, errorf(http.StatusBadRequest, "month %s has not finished", month)
	}
	st, err := s.store.View(ctx)
	if err != nil {
		return 0, err
	}
	billed := map[string]bool{}
	for _, i := range st.Invoices {
		if i.Month == month {
			billed[i.Org] = true
		}
	}
	var pending []*store.Invoice
	for id, org := range st.Organizations {
		if billed[id] || !org.Created.Before(first.AddDate(0, 1, 0)) {
			continue
		}
		usage, err := s.store.Usage(ctx, id)
		if err != nil {
			return 0, err
		}
		if in := invoice(org, month, s.Currency, usage[month], now); in != nil {
			pending = append(pending, in)
		}
	}
	if len(pending) == 0 {
		return 0, nil
	}
	issued := 0
	err = s.store.Update(ctx, func(st *store.State) error {
		issued = 0
	next:
		for _, in := range pending {
			for _, other := range st.Invoices {
				if other.Org == in.Org && other.Month == month {
					continue next // another replica issued it
				}
			}
			st.Invoices[in.ID] = in
			st.Record(store.Event{Org: in.Org, Actor: "system", Action: "invoice.issue", Target: in.ID})
			issued++
		}
		return nil
	})
	return issued, err
}

func (s *Server) billing(w http.ResponseWriter, r *http.Request, c caller) error {
	org := c.st.Organizations[c.org]
	usage, err := s.store.Usage(r.Context(), c.org)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	month := now.Format("2006-01")
	invoices := []*store.Invoice{}
	for _, i := range c.st.Invoices {
		if i.Org == c.org {
			invoices = append(invoices, i)
		}
	}
	sort.Slice(invoices, func(i, j int) bool { return invoices[i].Month > invoices[j].Month })
	estimate := invoice(org, month, s.Currency, usage[month], now)
	if estimate != nil {
		estimate.ID, estimate.Status = "", "estimate"
	}
	respond(w, http.StatusOK, map[string]any{
		"plan": org.Plan, "plans": Plans, "currency": s.Currency, "usage": usage, "estimate": estimate,
		"invoices": invoices, "cardPayments": s.Payments.SecretKey != "",
	})
	return nil
}

func (s *Server) closeMonth(w http.ResponseWriter, r *http.Request, _ caller) error {
	n, err := s.CloseMonth(r.Context(), r.URL.Query().Get("month"))
	if err != nil {
		return err
	}
	respond(w, http.StatusOK, map[string]int{"issued": n})
	return nil
}

func (s *Server) settle(ctx context.Context, id, status, actor string) error {
	return s.store.Update(ctx, func(st *store.State) error {
		in := st.Invoices[id]
		if in == nil {
			return errorf(http.StatusNotFound, "invoice not found")
		}
		if in.Status == status {
			return nil
		}
		if in.Status != "open" {
			return errorf(http.StatusConflict, "invoice is %s", in.Status)
		}
		in.Status = status
		if status == "paid" {
			now := time.Now().UTC()
			in.Paid = &now
		}
		st.Record(store.Event{Org: in.Org, Actor: actor, Action: "invoice." + status, Target: id})
		return nil
	})
}

func (s *Server) setInvoice(w http.ResponseWriter, r *http.Request, c caller) error {
	var in struct{ Status string }
	if err := readJSON(w, r, 4096, &in); err != nil {
		return err
	}
	if in.Status != "paid" && in.Status != "void" {
		return errorf(http.StatusBadRequest, "status must be paid or void")
	}
	if err := s.settle(r.Context(), r.PathValue("id"), in.Status, c.actor()); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// checkout opens a hosted payment page for an invoice. Card data never reaches
// OctoHorse.
func (s *Server) checkout(w http.ResponseWriter, r *http.Request, c caller) error {
	if s.Payments.SecretKey == "" {
		return errorf(http.StatusNotImplemented, "card payments are not configured on this control plane")
	}
	in := c.st.Invoices[r.PathValue("id")]
	if in == nil || in.Org != c.org {
		return errorf(http.StatusNotFound, "invoice not found")
	}
	if in.Status != "open" {
		return errorf(http.StatusConflict, "invoice is %s", in.Status)
	}
	back := strings.TrimSuffix(s.Payments.PublicURL, "/") + "/#billing"
	form := url.Values{
		"mode": {"payment"}, "success_url": {back}, "cancel_url": {back},
		"client_reference_id":                           {in.ID},
		"line_items[0][quantity]":                       {"1"},
		"line_items[0][price_data][currency]":           {in.Currency},
		"line_items[0][price_data][unit_amount]":        {strconv.FormatInt(in.Total, 10)},
		"line_items[0][price_data][product_data][name]": {"OctoHorse LBaaS " + in.Month},
	}
	if email := c.st.Organizations[c.org].Settings.BillingEmail; email != "" {
		form.Set("customer_email", email)
	}
	base := s.Payments.BaseURL
	if base == "" {
		base = "https://api.stripe.com"
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, base+"/v1/checkout/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.Payments.SecretKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Idempotency-Key", in.ID+"-"+strconv.FormatInt(time.Now().Unix()/3600, 10))
	client := s.Payments.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var out struct{ ID, URL string }
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err == nil {
		err = json.Unmarshal(data, &out)
	}
	if err != nil || res.StatusCode >= 300 || !strings.HasPrefix(out.URL, "https://") {
		s.log.Error("payment gateway refused the session", "status", res.Status)
		return errorf(http.StatusBadGateway, "payment gateway unavailable")
	}
	err = s.store.Update(r.Context(), func(st *store.State) error {
		if i := st.Invoices[in.ID]; i != nil {
			i.Session = out.ID
		}
		return nil
	})
	if err != nil {
		return err
	}
	respond(w, http.StatusOK, map[string]string{"url": out.URL})
	return nil
}

// verifySignature checks a gateway webhook: HMAC-SHA256 over "time.body".
func verifySignature(header, secret string, body []byte, now time.Time) bool {
	var stamp string
	var signatures []string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			stamp = v
		case "v1":
			signatures = append(signatures, v)
		}
	}
	t, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || secret == "" || now.Sub(time.Unix(t, 0)).Abs() > 5*time.Minute {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(stamp + "."))
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	for _, s := range signatures {
		if hmac.Equal([]byte(s), []byte(want)) {
			return true
		}
	}
	return false
}

// paymentWebhook marks invoices paid. It is authenticated by signature only.
func (s *Server) paymentWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(w, r, 1<<20)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !verifySignature(r.Header.Get("Stripe-Signature"), s.Payments.WebhookSecret, body, time.Now()) {
		s.fail(w, errorf(http.StatusUnauthorized, "invalid signature"))
		return
	}
	var event struct {
		Type string
		Data struct {
			Object struct {
				ID        string `json:"id"`
				Reference string `json:"client_reference_id"`
				Status    string `json:"payment_status"`
				Amount    int64  `json:"amount_total"`
				Currency  string `json:"currency"`
			}
		}
	}
	if err := json.Unmarshal(body, &event); err != nil {
		s.fail(w, errorf(http.StatusBadRequest, "invalid JSON"))
		return
	}
	o := event.Data.Object
	if (event.Type == "checkout.session.completed" || event.Type == "checkout.session.async_payment_succeeded") && o.Status == "paid" {
		st, err := s.store.View(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		in := st.Invoices[o.Reference]
		if in == nil || o.Amount != in.Total || !strings.EqualFold(o.Currency, in.Currency) {
			s.log.Warn("payment does not match an invoice", "reference", o.Reference, "session", o.ID)
		} else if err := s.settle(r.Context(), in.ID, "paid", "payment gateway"); err != nil {
			s.fail(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// report exports the traffic of a period as CSV.
func (s *Server) report(w http.ResponseWriter, r *http.Request, c caller) error {
	name := r.URL.Query().Get("range")
	if name == "" {
		name = "24h"
	}
	window, ok := ranges[name]
	if !ok {
		return errorf(http.StatusBadRequest, "range must be 15m, 1h, 24h or 7d")
	}
	a, err := s.analyze(r.Context(), c.st, c.org, r.URL.Query().Get("cluster"), window, time.Now())
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="octohorse-`+name+`.csv"`)
	out := csv.NewWriter(w)
	_ = out.Write([]string{"time", "requests", "rps", "2xx", "3xx", "4xx", "5xx", "p50_ms", "p95_ms", "p99_ms", "bytes_in", "bytes_out"})
	number := func(v uint64) string { return strconv.FormatUint(v, 10) }
	optional := func(v *float64) string {
		if v == nil {
			return ""
		}
		return strconv.FormatFloat(*v, 'f', 1, 64)
	}
	for _, p := range a.Series {
		_ = out.Write([]string{p.At.Format(time.RFC3339), number(p.Requests), strconv.FormatFloat(p.RPS, 'f', 2, 64),
			number(p.Status2xx), number(p.Status3xx), number(p.Status4xx), number(p.Status5xx),
			optional(p.P50), optional(p.P95), optional(p.P99), number(p.BytesIn), number(p.BytesOut)})
	}
	out.Flush()
	return nil
}

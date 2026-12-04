package control_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/control"
	"github.com/davidocoutoinacio-hash/LBaas/internal/link"
	"github.com/davidocoutoinacio-hash/LBaas/internal/store"
)

const platformConfig = `{"apiVersion":"octohorse/v1","listeners":[{"name":"web","port":8080}],"routes":[{"name":"app","listener":"web","pool":"app"}],
"pools":[{"name":"app","autoscale":{"targetRequestsPerSecond":1,"min":1,"max":9},"backends":[{"name":"a","address":"10.0.0.1:80","location":{"region":"sa-east-1"}}]}]}`

func (e *env) organization(name, plan string) (string, string) {
	e.t.Helper()
	org := e.call(e.admin, "POST", "/api/v1/orgs", `{"name":"`+name+`","plan":"`+plan+`"}`, 201)["id"].(string)
	return org, "?org=" + org
}

type enrolled struct{ link *link.Link }

func (n enrolled) report(t *testing.T, st api.NodeStatus) {
	t.Helper()
	if err := n.link.Report(context.Background(), st); err != nil {
		t.Fatal(err)
	}
}

func (e *env) enroll(q, cluster, name string) enrolled {
	e.t.Helper()
	token := e.call(e.admin, "POST", "/api/v1/clusters/"+cluster+"/tokens"+q, "{}", 201)["token"].(string)
	dir := e.t.TempDir()
	if err := link.Join(context.Background(), dir, e.nodes.URL, token, name); err != nil {
		e.t.Fatal(err)
	}
	l, err := link.Open(dir, e.log)
	if err != nil {
		e.t.Fatal(err)
	}
	return enrolled{l}
}

// backdate makes an organization look older.
func (e *env) backdate(q string, created time.Time) {
	e.t.Helper()
	if err := e.db.Update(context.Background(), func(st *store.State) error {
		st.Organizations[strings.TrimPrefix(q, "?org=")].Created = created
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
}

func status(requests, errors uint64, healthy bool) api.NodeStatus {
	st := api.NodeStatus{ProxyReady: true, Requests: requests}
	st.Location.Region = "sa-east-1"
	st.Traffic = api.Traffic{Status2xx: requests - errors, Status5xx: errors, Latency: make([]uint64, len(api.LatencyBounds)+1)}
	for i := range st.Traffic.Latency {
		if i >= 3 { // everything under 25 ms
			st.Traffic.Latency[i] = requests
		}
	}
	st.Pools = []api.PoolStatus{{Name: "app", Backends: []api.BackendStatus{{Name: "a", Healthy: healthy, Requests: requests}}}}
	return st
}

func TestAnalyticsAlertsAndWebhook(t *testing.T) {
	e := setup(t)
	_, q := e.organization("acme", "pro")
	e.call(e.admin, "PUT", "/api/v1/clusters/prod/config"+q, platformConfig, 200)
	node := e.enroll(q, "prod", "edge")

	var (
		mu       sync.Mutex
		received []string
		secret   string
	)
	hook := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		stamp, signature, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("OctoHorse-Signature"), "t="), ",v1=")
		mu.Lock()
		defer mu.Unlock()
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(stamp + "."))
		mac.Write(body)
		if signature != hex.EncodeToString(mac.Sum(nil)) {
			t.Error("bad signature")
		}
		var n struct {
			Event string
			Alert struct{ Kind string }
		}
		_ = json.Unmarshal(body, &n)
		received = append(received, n.Event+" "+n.Alert.Kind)
	}))
	defer hook.Close()
	e.call(e.admin, "PUT", "/api/v1/settings"+q, `{"webhookUrl":"http://example.com/x"}`, 400)
	secret = e.call(e.admin, "PUT", "/api/v1/settings"+q, `{"webhookUrl":"`+hook.URL+`"}`, 200)["webhookSecret"].(string)

	node.report(t, status(100, 0, true))
	node.report(t, status(1100, 200, false))

	a := e.call(e.admin, "GET", "/api/v1/analytics"+q+"&range=15m", "", 200)
	totals := a["totals"].(map[string]any)
	if totals["requests"].(float64) != 1000 || totals["errorRate"].(float64) != 0.2 {
		t.Fatalf("totals %v", totals)
	}
	if p95 := totals["p95"].(float64); p95 <= 10 || p95 > 25 {
		t.Fatalf("p95 %v", p95)
	}
	if region := a["regions"].([]any)[0].(map[string]any)["name"]; region != "sa-east-1" {
		t.Fatalf("region %v", region)
	}
	e.call(e.admin, "GET", "/api/v1/analytics"+q+"&range=forever", "", 400)

	// The guarded client refuses the loopback test server.
	if err := e.server.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(received) != 0 {
		t.Fatalf("private address reached: %v", received)
	}
	var kinds []string
	for _, item := range e.call(e.admin, "GET", "/api/v1/alerts"+q, "", 200)["active"].([]any) {
		kinds = append(kinds, item.(map[string]any)["kind"].(string))
	}
	for _, want := range []string{"backend.down", "pool.down", "errors.high", "scale.recommendation"} {
		if !strings.Contains(strings.Join(kinds, " "), want) {
			t.Fatalf("missing %s in %v", want, kinds)
		}
	}
	e.server.WebhookClient = hook.Client()
	node.report(t, status(1200, 200, true))
	if err := e.server.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(strings.Join(received, ","), "alert.resolved pool.down") {
		t.Fatalf("notifications %v", received)
	}
}

func TestBillingAndPayments(t *testing.T) {
	e := setup(t)
	_, q := e.organization("payer", "pro")
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Header.Get("Authorization") != "Bearer sk_test" || r.PostForm.Get("line_items[0][price_data][unit_amount]") != "4900" {
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write([]byte(`{"id":"cs_1","url":"https://checkout.example/cs_1"}`))
	}))
	defer gateway.Close()
	e.server.Payments = control.Payments{SecretKey: "sk_test", WebhookSecret: "whsec", BaseURL: gateway.URL}

	// Nothing can be billed for a month in progress.
	e.call(e.admin, "POST", "/api/v1/billing/close?month="+time.Now().UTC().Format("2006-01"), "", 400)
	e.backdate(q, time.Now().AddDate(0, -3, 0))
	month := time.Date(time.Now().Year(), time.Now().Month()-1, 1, 0, 0, 0, 0, time.UTC).Format("2006-01")
	for _, want := range []float64{1, 0} {
		if got := e.call(e.admin, "POST", "/api/v1/billing/close?month="+month, "", 200)["issued"].(float64); got != want {
			t.Fatalf("issued %v, want %v", got, want)
		}
	}
	invoice := e.call(e.admin, "GET", "/api/v1/billing"+q, "", 200)["invoices"].([]any)[0].(map[string]any)
	id := invoice["id"].(string)
	if url := e.call(e.admin, "POST", "/api/v1/billing/invoices/"+id+"/checkout"+q, "", 200)["url"]; url != "https://checkout.example/cs_1" {
		t.Fatal(url)
	}
	pay := func(secret string, amount int, want int) {
		t.Helper()
		body := []byte(`{"type":"checkout.session.completed","data":{"object":{"id":"cs_1","client_reference_id":"` + id + `","payment_status":"paid","amount_total":` + strconv.Itoa(amount) + `,"currency":"usd"}}}`)
		stamp := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(stamp + "."))
		mac.Write(body)
		req, _ := http.NewRequest("POST", e.api.URL+"/billing/stripe/webhook", bytes.NewReader(body))
		req.Header.Set("Stripe-Signature", "t="+stamp+",v1="+hex.EncodeToString(mac.Sum(nil)))
		res, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("webhook: %d, want %d", res.StatusCode, want)
		}
	}
	state := func() any {
		return e.call(e.admin, "GET", "/api/v1/billing"+q, "", 200)["invoices"].([]any)[0].(map[string]any)["status"]
	}
	pay("forged", 4900, 401)
	pay("whsec", 1, 204)
	if state() != "open" {
		t.Fatal("underpayment accepted")
	}
	pay("whsec", 4900, 204)
	if state() != "paid" {
		t.Fatal("payment not recorded")
	}
}

func TestMarketplaceAndSharedChallenges(t *testing.T) {
	e := setup(t)
	_, q := e.organization("shop", "pro")
	for i, id := range []string{"web-ha", "api-protection", "sticky-sessions", "canary", "blue-green", "tcp-service", "adaptive-shadow"} {
		cluster := "c" + strconv.Itoa(i)
		body := `{"cluster":"` + cluster + `","preview":true}`
		if y := e.call(e.admin, "POST", "/api/v1/marketplace/"+id+"/install"+q, body, 200)["yaml"].(string); !strings.Contains(y, "apiVersion") {
			t.Fatal(id, y)
		}
	}
	e.call(e.admin, "POST", "/api/v1/marketplace/web-ha/install"+q, `{"cluster":"prod"}`, 200)
	// Installing twice would clash with the existing names.
	e.call(e.admin, "POST", "/api/v1/marketplace/web-ha/install"+q, `{"cluster":"prod"}`, 422)
	e.call(e.admin, "POST", "/api/v1/marketplace/web-ha/install"+q, `{"cluster":"prod","params":{"name":"x","backends":"169.254.169.254:80"}}`, 422)

	first, second := e.enroll(q, "prod", "one"), e.enroll(q, "prod", "two")
	token := strings.Repeat("t", 32)
	if err := first.link.Publish(context.Background(), token, token+".thumbprint"); err != nil {
		t.Fatal(err)
	}
	if got, err := second.link.Lookup(context.Background(), token); err != nil || got != token+".thumbprint" {
		t.Fatal(got, err)
	}
	_, other := e.organization("other", "free")
	e.call(e.admin, "PUT", "/api/v1/clusters/prod/config"+other, platformConfig, 200)
	if _, err := e.enroll(other, "prod", "spy").link.Lookup(context.Background(), token); err == nil {
		t.Fatal("challenge leaked to another tenant")
	}
}

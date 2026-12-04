//go:build e2e

// Package e2e exercises a real node (agent and Envoy) with Docker Compose.
package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	web   = "http://127.0.0.1:18080"
	ready = "http://127.0.0.1:19902/readyz"
	file  = "../../deploy/compose/compose.yaml"
	// A separate project: the suite removes its volumes and must never touch
	// a stack someone is using.
	project = "octohorse-e2e"
)

var client = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

var extraEnv []string

func compose(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append([]string{"compose", "-p", project, "-f", file, "-f", "compose.e2e.yaml", "--profile", "managed"}, args...)...)
	cmd.Env = append(os.Environ(), extraEnv...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func must(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := compose(stdin, args...)
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return out
}

func octo(stdin string, args ...string) (string, error) {
	return compose(stdin, append([]string{"exec", "-T", "lb", "octohorse"}, args...)...)
}

func eventually(t *testing.T, limit time.Duration, what string, f func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < limit {
		if f() {
			return time.Since(start)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
	return 0
}

type reply struct {
	status  int
	backend string
	body    string
	header  http.Header
}

func get(url string, header ...string) (reply, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return reply{}, err
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := client.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return reply{res.StatusCode, res.Header.Get("X-Backend"), string(body), res.Header}, nil
}

func backends(n int, path string) map[string]int {
	seen := map[string]int{}
	for range n {
		if r, err := get(web + path); err == nil {
			seen[r.backend]++
		}
	}
	return seen
}

// traffic sends requests until stopped and counts everything but 200.
func traffic(path string) (stop func() (total, failed int64)) {
	var total, failed atomic.Int64
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				r, err := get(web + path)
				total.Add(1)
				if err != nil || r.status != 200 {
					failed.Add(1)
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	return func() (int64, int64) {
		close(done)
		wg.Wait()
		return total.Load(), failed.Load()
	}
}

func TestMain(m *testing.M) {
	_, _ = compose("", "down", "-v")
	ca, err := pebbleCA()
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer os.Remove(ca)
	extraEnv = []string{"PEBBLE_CA=" + ca}
	if out, err := compose("", "up", "-d", "--build", "lb", "app1", "app2", "pebble", "database", "control"); err != nil {
		fmt.Println(out)
		os.Exit(1)
	}
	code := 1
	for range 100 {
		if r, err := get(ready); err == nil && r.status == 200 {
			if !bothServing() {
				continue
			}
			code = m.Run()
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if code != 0 {
		out, _ := compose("", "logs", "--tail", "100", "lb")
		fmt.Println(out)
	}
	_, _ = compose("", "down", "-v")
	_ = os.Remove(ca)
	os.Exit(code)
}

func bothServing() bool {
	s := backends(10, "/")
	return s["app1"] > 0 && s["app2"] > 0
}

// pebbleCA extracts the certificate that signs the test ACME server.
func pebbleCA() (string, error) {
	f, err := os.CreateTemp("", "pebble-*.pem")
	if err != nil {
		return "", err
	}
	f.Close()
	const name = "octohorse-e2e-pebble-ca"
	_ = exec.Command("docker", "rm", "-f", name).Run()
	if out, err := exec.Command("docker", "create", "--name", name, "ghcr.io/letsencrypt/pebble:latest").CombinedOutput(); err != nil {
		return "", fmt.Errorf("%v: %s", err, out)
	}
	defer func() { _ = exec.Command("docker", "rm", "-f", name).Run() }()
	if out, err := exec.Command("docker", "cp", name+":/test/certs/pebble.minica.pem", f.Name()).CombinedOutput(); err != nil {
		return "", fmt.Errorf("%v: %s", err, out)
	}
	return f.Name(), os.Chmod(f.Name(), 0o644)
}

func TestBalancing(t *testing.T) {
	seen := backends(40, "/")
	if seen["app1"] != 20 || seen["app2"] != 20 {
		t.Fatalf("round robin: %v", seen)
	}
}

func TestSpoofedForwardingHeader(t *testing.T) {
	r, err := get(web+"/", "X-Forwarded-For", "6.6.6.6")
	if err != nil {
		t.Fatal(err)
	}
	// The real peer is appended last, so it is what backends must trust.
	last := strings.TrimSpace(r.body[strings.LastIndexAny(r.body, "=,")+1:])
	if last == "6.6.6.6" {
		t.Fatalf("client controls the forwarded address: %s", r.body)
	}
}

func TestAccessDeny(t *testing.T) {
	r, err := get(web+"/blocked", "X-Forwarded-For", "10.0.0.1")
	if err != nil || r.status != 403 {
		t.Fatalf("expected 403, got %d %v", r.status, err)
	}
	// Path tricks must not reach the route under another name.
	conn, err := net.Dial("tcp", "127.0.0.1:18080")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "GET /x/..//blocked HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if !strings.Contains(line, "403") {
		t.Fatalf("normalised path bypassed the rule: %q", line)
	}
}

func TestRequestSmugglingRejected(t *testing.T) {
	conn, err := net.Dial("tcp", "127.0.0.1:18080")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 11\r\n\r\nabcd")
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if !strings.Contains(line, "400") {
		t.Fatalf("ambiguous request accepted: %q", line)
	}
}

func TestRateLimit(t *testing.T) {
	codes := map[int]int{}
	for range 30 {
		if r, err := get(web + "/limited"); err == nil {
			codes[r.status]++
		}
	}
	if codes[429] == 0 || codes[200] == 0 {
		t.Fatalf("rate limit not enforced: %v", codes)
	}
}

func TestStickySessions(t *testing.T) {
	first, err := get(web + "/sticky")
	if err != nil {
		t.Fatal(err)
	}
	cookie := first.header.Get("Set-Cookie")
	if !strings.Contains(cookie, "oh_session=") || !strings.Contains(cookie, "HttpOnly") {
		t.Fatalf("cookie: %q", cookie)
	}
	value := strings.Split(cookie, ";")[0]
	for range 20 {
		r, err := get(web+"/sticky", "Cookie", value)
		if err != nil || r.backend != first.backend {
			t.Fatalf("session moved from %s to %s (%v)", first.backend, r.backend, err)
		}
	}
}

func TestTLS(t *testing.T) {
	dial := func(name string, max uint16) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", "127.0.0.1:18443",
			&tls.Config{ServerName: name, InsecureSkipVerify: true, MaxVersion: max, MinVersion: tls.VersionTLS10, NextProtos: []string{"h2"}})
	}
	conn, err := dial("demo.localhost", 0)
	if err != nil {
		t.Fatal(err)
	}
	state := conn.ConnectionState()
	conn.Close()
	if state.NegotiatedProtocol != "h2" || state.PeerCertificates[0].DNSNames[0] != "demo.localhost" {
		t.Fatalf("unexpected session: %s %v", state.NegotiatedProtocol, state.PeerCertificates[0].DNSNames)
	}
	if c, err := dial("other.localhost", 0); err == nil {
		c.Close()
		t.Fatal("unknown server name accepted")
	}
	if c, err := dial("demo.localhost", tls.VersionTLS11); err == nil {
		c.Close()
		t.Fatal("TLS 1.1 accepted")
	}
}

func TestTCPAndUDP(t *testing.T) {
	r, err := get("http://127.0.0.1:19000/tcp")
	if err != nil || r.status != 200 {
		t.Fatalf("tcp: %v %v", r, err)
	}
	conn, err := net.Dial("udp", "127.0.0.1:19001")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 64)
	eventually(t, 10*time.Second, "udp echo", func() bool {
		_, _ = conn.Write([]byte("ping"))
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, err := conn.Read(buf)
		return err == nil && string(buf[:n]) == "app1 ping"
	})
}

func TestInvalidAndRejectedConfigKeepServing(t *testing.T) {
	before := must(t, "", "exec", "-T", "lb", "octohorse", "config")
	if out, err := octo("apiVersion: octohorse/v1\nbogus: 1\n", "apply", "-f", "-"); err == nil {
		t.Fatalf("invalid document accepted: %s", out)
	}
	// Valid for OctoHorse, impossible for the proxy: the port is already taken
	// by the agent, so Envoy answers with a NACK.
	out, err := octo("", "listener", "add", "clash", "--port", "9902", "--protocol", "tcp", "--pool", "app")
	if err == nil || !strings.Contains(out, "rejected") {
		t.Fatalf("expected a proxy rejection, got %v: %s", err, out)
	}
	if after := must(t, "", "exec", "-T", "lb", "octohorse", "config"); after != before {
		t.Fatalf("configuration changed:\n%s", after)
	}
	if r, err := get(web + "/"); err != nil || r.status != 200 {
		t.Fatalf("not serving after rejection: %v %v", r.status, err)
	}
}

func TestFailoverAndRecovery(t *testing.T) {
	stop := traffic("/")
	time.Sleep(time.Second)
	must(t, "", "stop", "-t", "0", "app2")
	took := eventually(t, 20*time.Second, "app2 out of rotation", func() bool {
		s := backends(10, "/")
		return s["app1"] == 10
	})
	time.Sleep(3 * time.Second)
	total, failed := stop()
	t.Logf("backend killed: removed in %s; %d of %d requests failed", took, failed, total)
	if float64(failed) > 0.01*float64(total) {
		t.Fatalf("too many failures during failover: %d/%d", failed, total)
	}
	must(t, "", "start", "app2")
	took = eventually(t, 40*time.Second, "app2 back", func() bool { return backends(10, "/")["app2"] > 0 })
	t.Logf("backend restored after %s", took)
}

func TestChangesDoNotDropRequests(t *testing.T) {
	stop := traffic("/?sleep=50ms")
	time.Sleep(time.Second)
	for _, args := range [][]string{
		{"backend", "drain", "app", "app2"},
		{"backend", "enable", "app", "app2"},
		{"backend", "remove", "app", "app2"},
		{"backend", "add", "app", "app2", "app2:8080"},
		{"route", "create", "extra", "--pool", "app", "--path", "/extra"},
		{"route", "remove", "extra"},
	} {
		if out, err := octo("", args...); err != nil {
			t.Errorf("%v: %v %s", args, err, out)
		}
		time.Sleep(500 * time.Millisecond)
	}
	time.Sleep(time.Second)
	total, failed := stop()
	t.Logf("%d requests across 6 changes, %d failed", total, failed)
	if failed != 0 {
		t.Fatalf("%d requests failed during configuration changes", failed)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	if out, err := octo("", "route", "create", "persisted", "--pool", "app", "--path", "/persisted"); err != nil {
		t.Fatal(out)
	}
	before := must(t, "", "exec", "-T", "lb", "octohorse", "config")
	must(t, "", "restart", "lb")
	eventually(t, 40*time.Second, "node ready", func() bool { r, err := get(ready); return err == nil && r.status == 200 })
	eventually(t, 20*time.Second, "traffic", func() bool { r, err := get(web + "/persisted"); return err == nil && r.status == 200 })
	if after := must(t, "", "exec", "-T", "lb", "octohorse", "config"); after != before {
		t.Fatalf("state lost:\n%s", after)
	}
}

func TestAdminNotExposed(t *testing.T) {
	r, err := get("http://127.0.0.1:19902/config_dump")
	if err != nil || r.status != 404 {
		t.Fatalf("admin surface reachable: %d %v", r.status, err)
	}
	r, err = get("http://127.0.0.1:19902/metrics")
	if err != nil || !strings.Contains(r.body, "octohorse_backend_healthy") || !strings.Contains(r.body, "envoy_cluster_upstream_rq") {
		t.Fatalf("metrics missing: %v", err)
	}
}

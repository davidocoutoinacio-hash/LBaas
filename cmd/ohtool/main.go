// Command ohtool provides a demo backend and a load generator used by the
// examples and the end-to-end tests.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ohtool backend|load [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "backend":
		backend(os.Args[2:])
	case "load":
		load(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "unknown tool", os.Args[1])
		os.Exit(2)
	}
}

func backend(args []string) {
	fs := flag.NewFlagSet("backend", flag.ExitOnError)
	addr := fs.String("addr", ":8080", "listen address")
	name := fs.String("name", os.Getenv("NAME"), "name reported in responses")
	_ = fs.Parse(args)
	var broken atomic.Bool
	var delay atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(time.Duration(delay.Load()))
		if broken.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	// Test controls. Never expose this tool outside a test network.
	mux.HandleFunc("/control", func(w http.ResponseWriter, r *http.Request) {
		if v := r.URL.Query().Get("healthy"); v != "" {
			broken.Store(v == "false")
		}
		if v := r.URL.Query().Get("delay"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			delay.Store(int64(d))
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		wait := time.Duration(delay.Load())
		if v, err := time.ParseDuration(r.URL.Query().Get("sleep")); err == nil && v <= 30*time.Second {
			wait += v
		}
		time.Sleep(wait)
		w.Header().Set("X-Backend", *name)
		fmt.Fprintf(w, "%s %s xff=%s\n", *name, r.URL.Path, r.Header.Get("X-Forwarded-For"))
	})
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go udpEcho(*addr, *name)
	log.Fatal(srv.ListenAndServe())
}

func udpEcho(addr, name string) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Print(err)
		return
	}
	buf := make([]byte, 2048)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = conn.WriteTo(append([]byte(name+" "), buf[:n]...), peer)
	}
}

type result struct {
	latencies []time.Duration
	status    map[int]int
	backends  map[string]int
	failed    int
}

func load(args []string) {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	url := fs.String("url", "http://127.0.0.1:8080/", "target")
	host := fs.String("host", "", "Host header")
	workers := fs.Int("c", 64, "concurrent connections")
	duration := fs.Duration("d", 10*time.Second, "duration")
	rps := fs.Int("rps", 0, "total requests per second, 0 for as fast as possible")
	_ = fs.Parse(args)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: *workers, MaxConnsPerHost: *workers}}
	results := make([]result, *workers)
	deadline := time.Now().Add(*duration)
	start := time.Now()
	var wg sync.WaitGroup
	for i := range *workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := &results[i]
			r.status, r.backends = map[int]int{}, map[string]int{}
			var pace <-chan time.Time
			if *rps > 0 {
				ticker := time.NewTicker(time.Duration(*workers) * time.Second / time.Duration(*rps))
				defer ticker.Stop()
				pace = ticker.C
			}
			for time.Now().Before(deadline) {
				if pace != nil {
					<-pace
				}
				req, err := http.NewRequest(http.MethodGet, *url, nil)
				if err != nil {
					log.Fatal(err)
				}
				if *host != "" {
					req.Host = *host
				}
				t := time.Now()
				res, err := client.Do(req)
				if err != nil {
					r.failed++
					continue
				}
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
				r.latencies = append(r.latencies, time.Since(t))
				r.status[res.StatusCode]++
				r.backends[res.Header.Get("X-Backend")]++
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	total := result{status: map[int]int{}, backends: map[string]int{}}
	for _, r := range results {
		total.latencies = append(total.latencies, r.latencies...)
		total.failed += r.failed
		for k, v := range r.status {
			total.status[k] += v
		}
		for k, v := range r.backends {
			total.backends[k] += v
		}
	}
	slices.Sort(total.latencies)
	pct := func(p float64) time.Duration {
		if len(total.latencies) == 0 {
			return 0
		}
		return total.latencies[int(p*float64(len(total.latencies)-1))].Round(10 * time.Microsecond)
	}
	fmt.Printf("requests=%d transport_errors=%d duration=%s rps=%.0f\n", len(total.latencies), total.failed, elapsed.Round(time.Millisecond), float64(len(total.latencies))/elapsed.Seconds())
	fmt.Printf("latency p50=%s p90=%s p99=%s p99.9=%s max=%s\n", pct(.5), pct(.9), pct(.99), pct(.999), pct(1))
	keys := make([]int, 0, len(total.status))
	for k := range total.status {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, k := range keys {
		fmt.Printf("status %d: %d\n", k, total.status[k])
	}
	fmt.Println("backends:", total.backends)
}

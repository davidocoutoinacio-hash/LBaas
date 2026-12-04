// Package cli implements the octohorse command line.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/api"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
	"github.com/davidocoutoinacio-hash/LBaas/internal/sockhttp"
)

// Version is set at build time.
var Version = "dev"

const usage = `OctoHorse LBaaS

Usage: octohorse <command> [arguments]

Node
  agent                              run a load balancer node
  status [--json]                    live state of the local node

Configuration (local node)
  init [-o file]                     write a starter configuration
  validate -f file                   check a configuration file
  apply -f file                      replace the configuration
  config                             print the current configuration
  listener add NAME --port N         [--protocol http|https|tcp|udp] [--pool P]
                                     [--tls auto|selfsigned] [--domain D,...] [--email E]
  listener remove NAME
  pool add NAME                      [--algorithm A] [--health-path /healthz]
  pool remove NAME
  backend add POOL NAME HOST:PORT    [--weight N]  (creates the pool if needed)
  backend remove|drain|enable POOL NAME
  route create NAME --pool P         [--host H,...] [--path /] [--listener web]
  route remove NAME

Platform
  control                            run the control plane
  remote ...                         manage clusters through the control plane
  dns -config file                   run the global DNS service
  version

The local commands talk to the agent in $OCTOHORSE_RUN (default /run/octohorse).
`

// Command is an extension command.
type Command func(ctx context.Context, args []string, out, errOut io.Writer) error

var commands = map[string]Command{}

// Run executes a command line and returns the exit status.
func Run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errOut, usage)
		return 2
	}
	name, rest := args[0], args[1:]
	var err error
	switch name {
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
	case "version":
		fmt.Fprintln(out, Version)
	default:
		if c, ok := commands[name]; ok {
			err = c(ctx, rest, out, errOut)
		} else {
			err = local(ctx, name, rest, out, errOut)
		}
	}
	if errors.Is(err, flag.ErrHelp) {
		return 2
	}
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	return 0
}

// parse accepts flags before, between and after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional, args = append(positional, args[0]), args[1:]
	}
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func runDir() string { return env("OCTOHORSE_RUN", "/run/octohorse") }

func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

type node struct {
	client *http.Client
}

func dial() node { return node{sockhttp.Client(sockhttp.Path(runDir(), "agent.sock"))} }

func (n node) call(ctx context.Context, method, path string, body []byte, header map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://agent"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the agent (is it running, with OCTOHORSE_RUN=%s?): %w", runDir(), err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("agent: %s", res.Status)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

func (n node) put(ctx context.Context, c *model.Config, ifMatch string) (string, error) {
	data, err := c.YAML()
	if err != nil {
		return "", err
	}
	var res struct {
		Revision string `json:"revision"`
	}
	header := map[string]string{}
	if ifMatch != "" {
		header["If-Match"] = ifMatch
	}
	err = n.call(ctx, http.MethodPut, "/v1/config", data, header, &res)
	return res.Revision, err
}

// edit changes the current configuration, refusing to overwrite concurrent
// changes.
func edit(ctx context.Context, out io.Writer, change func(*model.Config) error) error {
	n := dial()
	var doc api.ConfigDocument
	if err := n.call(ctx, http.MethodGet, "/v1/config", nil, nil, &doc); err != nil {
		return err
	}
	if err := change(doc.Config); err != nil {
		return err
	}
	doc.Config.ApplyDefaults()
	if err := doc.Config.Validate(); err != nil {
		return err
	}
	rev, err := n.put(ctx, doc.Config, doc.Revision)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "applied revision", rev)
	return nil
}

func readConfig(file string) (*model.Config, error) {
	if file == "" {
		return nil, errors.New("-f file is required")
	}
	var (
		data []byte
		err  error
	)
	if file == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, model.MaxDocumentSize+1))
	} else {
		data, err = os.ReadFile(file)
	}
	if err != nil {
		return nil, err
	}
	return model.Parse(data)
}

const starter = `apiVersion: octohorse/v1
listeners:
  - name: web
    port: 8080
routes:
  - name: app
    listener: web
    pool: app
pools:
  - name: app
    algorithm: least_request
    healthCheck:
      path: /healthz
    backends:
      - name: app-1
        address: 10.0.0.2:8080
      - name: app-2
        address: 10.0.0.3:8080
`

func remove[T any](items []T, match func(T) bool) ([]T, bool) {
	for i, v := range items {
		if match(v) {
			return append(items[:i], items[i+1:]...), true
		}
	}
	return items, false
}

func local(ctx context.Context, name string, args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		file      = fs.String("f", "", "configuration file, or - for standard input")
		output    = fs.String("o", "octohorse.yaml", "output file")
		asJSON    = fs.Bool("json", false, "print JSON")
		port      = fs.Int("port", 0, "listener port")
		protocol  = fs.String("protocol", "", "listener protocol")
		pool      = fs.String("pool", "", "target pool")
		tlsMode   = fs.String("tls", "", "TLS mode")
		domains   = fs.String("domain", "", "comma separated TLS domains")
		email     = fs.String("email", "", "ACME contact")
		algorithm = fs.String("algorithm", "", "balancing algorithm")
		health    = fs.String("health-path", "/healthz", "health check path, empty to disable")
		weight    = fs.Int("weight", 0, "backend weight")
		hosts     = fs.String("host", "", "comma separated host names")
		path      = fs.String("path", "/", "path prefix")
		listen    = fs.String("listener", "web", "listener name")
	)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	need := func(n int, form string) error {
		if len(pos) != n {
			return fmt.Errorf("usage: octohorse %s %s", name, form)
		}
		return nil
	}

	switch name {
	case "init":
		f, err := os.OpenFile(*output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString(starter)
		fmt.Fprintln(out, "wrote", *output)
		return err
	case "validate":
		if _, err := readConfig(*file); err != nil {
			return err
		}
		fmt.Fprintln(out, "configuration is valid")
		return nil
	case "apply":
		c, err := readConfig(*file)
		if err != nil {
			return err
		}
		rev, err := dial().put(ctx, c, "")
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "applied revision", rev)
		return nil
	case "config":
		var doc api.ConfigDocument
		if err := dial().call(ctx, http.MethodGet, "/v1/config", nil, nil, &doc); err != nil {
			return err
		}
		data, err := doc.Config.YAML()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "# revision %s\n%s", doc.Revision, data)
		return nil
	case "status":
		var st api.NodeStatus
		if err := dial().call(ctx, http.MethodGet, "/v1/status", nil, nil, &st); err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		printStatus(out, st)
		return nil
	}

	if len(pos) == 0 {
		return fmt.Errorf("unknown command %q; run octohorse help", name)
	}
	action, pos := pos[0], pos[1:]
	name += " " + action
	switch name {
	case "listener add":
		if err := need(1, "NAME --port N"); err != nil {
			return err
		}
		return edit(ctx, out, func(c *model.Config) error {
			l := model.Listener{Name: pos[0], Port: *port, Protocol: *protocol, Pool: *pool}
			if *tlsMode != "" {
				l.TLS = &model.TLS{Mode: *tlsMode, Domains: list(*domains), Email: *email}
				if l.Protocol == "" {
					l.Protocol = model.ProtoHTTPS
				}
			}
			c.Listeners = append(c.Listeners, l)
			return nil
		})
	case "pool add":
		if err := need(1, "NAME"); err != nil {
			return err
		}
		return edit(ctx, out, func(c *model.Config) error {
			c.Pools = append(c.Pools, newPool(pos[0], *algorithm, *health))
			return nil
		})
	case "backend add":
		if err := need(3, "POOL NAME HOST:PORT"); err != nil {
			return err
		}
		return edit(ctx, out, func(c *model.Config) error {
			if c.Pool(pos[0]) == nil {
				c.Pools = append(c.Pools, newPool(pos[0], *algorithm, *health))
			}
			p := c.Pool(pos[0])
			p.Backends = append(p.Backends, model.Backend{Name: pos[1], Address: strings.TrimPrefix(pos[2], "http://"), Weight: *weight})
			return nil
		})
	case "backend remove", "backend drain", "backend enable":
		if err := need(2, "POOL NAME"); err != nil {
			return err
		}
		return edit(ctx, out, func(c *model.Config) error {
			p := c.Pool(pos[0])
			if p == nil {
				return fmt.Errorf("pool %q does not exist", pos[0])
			}
			for i := range p.Backends {
				if p.Backends[i].Name != pos[1] {
					continue
				}
				if action == "remove" {
					p.Backends = append(p.Backends[:i], p.Backends[i+1:]...)
				} else {
					p.Backends[i].Drain = action == "drain"
				}
				return nil
			}
			return fmt.Errorf("backend %q does not exist", pos[1])
		})
	case "route create":
		if err := need(1, "NAME --pool P"); err != nil {
			return err
		}
		return edit(ctx, out, func(c *model.Config) error {
			if c.Listener(*listen) == nil && *listen == "web" {
				p := *port
				if p == 0 {
					p = 8080
				}
				c.Listeners = append(c.Listeners, model.Listener{Name: "web", Port: p})
			}
			c.Routes = append(c.Routes, model.Route{Name: pos[0], Listener: *listen, Hosts: list(*hosts), PathPrefix: *path, Pool: *pool})
			return nil
		})
	case "listener remove", "pool remove", "route remove":
		if err := need(1, "NAME"); err != nil {
			return err
		}
		return edit(ctx, out, func(c *model.Config) error {
			var found bool
			switch name {
			case "listener remove":
				c.Listeners, found = remove(c.Listeners, func(v model.Listener) bool { return v.Name == pos[0] })
			case "pool remove":
				c.Pools, found = remove(c.Pools, func(v model.Pool) bool { return v.Name == pos[0] })
			default:
				c.Routes, found = remove(c.Routes, func(v model.Route) bool { return v.Name == pos[0] })
			}
			if !found {
				return fmt.Errorf("%q does not exist", pos[0])
			}
			return nil
		})
	}
	return fmt.Errorf("unknown command %q; run octohorse help", name)
}

func newPool(name, algorithm, health string) model.Pool {
	p := model.Pool{Name: name, Algorithm: algorithm}
	if health != "" {
		p.HealthCheck = &model.HealthCheck{Path: health}
	}
	return p
}

func printStatus(out io.Writer, st api.NodeStatus) {
	fmt.Fprintf(out, "revision %s  proxy connected=%t ready=%t  managed=%t  requests=%d\n",
		st.Revision, st.ProxyConnected, st.ProxyReady, st.Managed, st.Requests)
	if st.LastError != "" {
		fmt.Fprintln(out, "last error:", st.LastError)
	}
	w := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "POOL\tBACKEND\tADDRESS\tSTATE\tWEIGHT\tACTIVE\tREQUESTS\tERRORS\tLATENCY")
	sort.Slice(st.Pools, func(i, j int) bool { return st.Pools[i].Name < st.Pools[j].Name })
	for _, p := range st.Pools {
		for _, b := range p.Backends {
			state := "unhealthy"
			if b.Healthy {
				state = "healthy"
			}
			if b.Draining {
				state = "draining"
			}
			latency := "-"
			if b.Latency > 0 {
				latency = time.Duration(b.Latency * float64(time.Millisecond)).Round(100 * time.Microsecond).String()
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%s\n", p.Name, b.Name, b.Address, state, b.Weight, b.Active, b.Requests, b.Errors, latency)
		}
	}
	_ = w.Flush()
}

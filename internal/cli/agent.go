package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"

	"github.com/davidocoutoinacio-hash/LBaas/internal/agent"
	"github.com/davidocoutoinacio-hash/LBaas/internal/certs"
	"github.com/davidocoutoinacio-hash/LBaas/internal/envoy"
	"github.com/davidocoutoinacio-hash/LBaas/internal/geo"
	"github.com/davidocoutoinacio-hash/LBaas/internal/xds"
)

func init() { commands["agent"] = runAgent }

// httpClientWithCA trusts an additional certificate authority.
func httpClientWithCA(file string) (*http.Client, error) {
	if file == "" {
		return nil, nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("no certificate found in " + file)
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: t}, nil
}

func runAgent(ctx context.Context, args []string, _, errOut io.Writer) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		state       = fs.String("state", env("OCTOHORSE_STATE", "/var/lib/octohorse"), "persistent state directory")
		run         = fs.String("run", runDir(), "directory for local sockets")
		seed        = fs.String("config", os.Getenv("OCTOHORSE_CONFIG"), "initial configuration, used when no state exists")
		metrics     = fs.String("metrics", env("OCTOHORSE_METRICS", "127.0.0.1:9902"), "metrics and health address, empty to disable")
		binary      = fs.String("envoy", env("OCTOHORSE_ENVOY", "envoy"), "envoy binary, empty if run separately")
		concurrency = fs.Int("concurrency", 0, "proxy worker threads, 0 for all CPUs")
		connections = fs.Int("max-connections", 50000, "maximum client connections")
		heap        = fs.Int("max-heap", 0, "proxy heap limit in bytes, 0 to disable")
		directory   = fs.String("acme-directory", os.Getenv("OCTOHORSE_ACME_DIRECTORY"), "ACME directory URL")
		acmeCA      = fs.String("acme-ca", "", "extra CA trusted for the ACME server")
		region      = fs.String("region", os.Getenv("OCTOHORSE_REGION"), "region of this node, shown on the map")
		provider    = fs.String("provider", os.Getenv("OCTOHORSE_PROVIDER"), "hosting provider of this node")
		dnsSolver   = fs.String("acme-dns", os.Getenv("OCTOHORSE_ACME_DNS"), "DNS-01 provider for wildcards: cloudflare or exec:/path")
		otlp        = fs.String("otlp", os.Getenv("OCTOHORSE_OTLP"), "OpenTelemetry collector host:port (gRPC) for request traces")
		sample      = fs.Float64("trace-sample", 1, "percentage of requests traced")
		coordinates = fs.String("location", os.Getenv("OCTOHORSE_LOCATION"), "\"latitude,longitude\", if the region is not a known code")
	)
	join := joinFlags(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(errOut, nil))
	client, err := httpClientWithCA(*acmeCA)
	if err != nil {
		return err
	}
	location, err := geo.Parse(*region, *provider, *coordinates)
	if err != nil {
		return err
	}
	node, err := join(ctx, *state, log)
	if err != nil {
		return err
	}
	var (
		remote func(context.Context, *agent.Agent)
		shared certs.Shared
	)
	if node != nil {
		remote = func(ctx context.Context, a *agent.Agent) { node.Run(ctx, a) }
		shared = node
	}
	solver, err := certs.NewDNSSolver(*dnsSolver, os.Getenv("CLOUDFLARE_API_TOKEN"))
	if err != nil {
		return err
	}
	var tracing *xds.Tracing
	if *otlp != "" {
		if tracing, err = xds.ParseTracing(*otlp, *sample); err != nil {
			return err
		}
	}
	return agent.Run(ctx, agent.Options{
		Version: Version, Location: location, Shared: shared, DNS: solver, Tracing: tracing, StateDir: *state, RunDir: *run, SeedFile: *seed, MetricsAddr: *metrics,
		ACMEDirectory: *directory, ACMEClient: client, Remote: remote, Log: log,
		Envoy: envoy.Settings{Binary: *binary, Concurrency: *concurrency, MaxConnections: *connections, MaxHeapBytes: *heap},
	})
}

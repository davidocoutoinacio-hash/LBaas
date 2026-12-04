// Package envoy runs the data plane process and reads its local admin API.
package envoy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/xds"
)

// Settings describes the proxy process.
type Settings struct {
	Binary         string
	Concurrency    int // worker threads; 0 uses every CPU
	MaxConnections int // downstream connections accepted by the whole proxy
	MaxHeapBytes   int // 0 disables the memory overload actions
	BootstrapPath  string
	XDSSocket      string
	AdminSocket    string
}

type obj = map[string]any

// Bootstrap renders the static Envoy configuration. Everything else is dynamic.
// The admin interface is only reachable through a private Unix socket.
func Bootstrap(s Settings) ([]byte, error) {
	if s.MaxConnections <= 0 {
		return nil, errors.New("max connections must be positive")
	}
	ads := obj{"ads": obj{}, "resource_api_version": "V3"}
	monitors := []obj{{
		"name": "envoy.resource_monitors.global_downstream_max_connections",
		"typed_config": obj{
			"@type":                             "type.googleapis.com/envoy.extensions.resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig",
			"max_active_downstream_connections": s.MaxConnections,
		},
	}}
	overload := obj{"refresh_interval": "0.25s"}
	if s.MaxHeapBytes > 0 {
		const heap = "envoy.resource_monitors.fixed_heap"
		monitors = append(monitors, obj{"name": heap, "typed_config": obj{
			"@type":               "type.googleapis.com/envoy.extensions.resource_monitors.fixed_heap.v3.FixedHeapConfig",
			"max_heap_size_bytes": strconv.Itoa(s.MaxHeapBytes),
		}})
		action := func(name string, at float64) obj {
			return obj{"name": "envoy.overload_actions." + name, "triggers": []obj{{"name": heap, "threshold": obj{"value": at}}}}
		}
		overload["actions"] = []obj{action("shrink_heap", 0.90), action("disable_http_keepalive", 0.92), action("stop_accepting_requests", 0.97)}
	}
	overload["resource_monitors"] = monitors
	return json.MarshalIndent(obj{
		"node":  obj{"id": xds.NodeID, "cluster": "octohorse"},
		"admin": obj{"address": obj{"pipe": obj{"path": s.AdminSocket, "mode": 0o600}}},
		"dynamic_resources": obj{
			"ads_config": obj{"api_type": "GRPC", "transport_api_version": "V3",
				"grpc_services": []obj{{"envoy_grpc": obj{"cluster_name": "octohorse_xds"}}}},
			"cds_config": ads, "lds_config": ads,
		},
		"static_resources": obj{"clusters": []obj{{
			"name": "octohorse_xds", "type": "STATIC", "connect_timeout": "1s",
			"typed_extension_protocol_options": obj{"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": obj{
				"@type":                "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
				"explicit_http_config": obj{"http2_protocol_options": obj{}},
			}},
			"load_assignment": obj{"cluster_name": "octohorse_xds", "endpoints": []obj{{"lb_endpoints": []obj{{
				"endpoint": obj{"address": obj{"pipe": obj{"path": s.XDSSocket}}},
			}}}}},
		}}},
		"overload_manager": overload,
	}, "", "  ")
}

// Run keeps the proxy running until ctx ends, restarting it with backoff.
func Run(ctx context.Context, s Settings, log *slog.Logger) error {
	boot, err := Bootstrap(s)
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.BootstrapPath, boot, 0o600); err != nil {
		return err
	}
	if _, err := exec.LookPath(s.Binary); err != nil {
		return fmt.Errorf("envoy binary: %w", err)
	}
	backoff := time.Second
	for ctx.Err() == nil {
		args := []string{"-c", s.BootstrapPath, "--log-level", "warning", "--disable-hot-restart", "--drain-time-s", "15"}
		if s.Concurrency > 0 {
			args = append(args, "--concurrency", strconv.Itoa(s.Concurrency))
		}
		cmd := exec.CommandContext(ctx, s.Binary, args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 20 * time.Second
		started := time.Now()
		err := cmd.Run()
		if ctx.Err() != nil {
			break
		}
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		log.Error("envoy exited, restarting", "error", err, "in", backoff)
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, 30*time.Second)
	}
	return nil
}

// Admin reads the proxy admin API.
type Admin struct{ client *http.Client }

// NewAdmin connects to the admin Unix socket.
func NewAdmin(socket string) *Admin {
	return &Admin{client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}
}

func (a *Admin) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://envoy"+path, nil)
	if err != nil {
		return nil, err
	}
	res, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err == nil && res.StatusCode != http.StatusOK {
		err = fmt.Errorf("envoy admin %s: %s", path, res.Status)
	}
	return body, err
}

// Ready reports whether the proxy finished initialising.
func (a *Admin) Ready(ctx context.Context) bool {
	_, err := a.get(ctx, "/ready")
	return err == nil
}

// Prometheus returns the proxy metrics.
func (a *Admin) Prometheus(ctx context.Context) ([]byte, error) {
	return a.get(ctx, "/stats/prometheus")
}

// Host is the live state of one upstream endpoint. Counters are cumulative.
type Host struct {
	Cluster  string
	Address  string // ip:port
	Hostname string
	Healthy  bool
	Requests uint64
	Success  uint64
	Errors   uint64
	Active   uint64
}

// Hosts lists the endpoints of every cluster.
func (a *Admin) Hosts(ctx context.Context) ([]Host, error) {
	body, err := a.get(ctx, "/clusters?format=json")
	if err != nil {
		return nil, err
	}
	return parseHosts(body)
}

func parseHosts(body []byte) ([]Host, error) {
	var doc struct {
		ClusterStatuses []struct {
			Name         string `json:"name"`
			HostStatuses []struct {
				Hostname string `json:"hostname"`
				Address  struct {
					SocketAddress struct {
						Address   string `json:"address"`
						PortValue int    `json:"port_value"`
					} `json:"socket_address"`
				} `json:"address"`
				Stats []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"stats"`
				HealthStatus struct {
					FailedActive  bool   `json:"failed_active_health_check"`
					FailedOutlier bool   `json:"failed_outlier_check"`
					Pending       bool   `json:"pending_active_hc"`
					EDS           string `json:"eds_health_status"`
				} `json:"health_status"`
			} `json:"host_statuses"`
		} `json:"cluster_statuses"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []Host
	for _, c := range doc.ClusterStatuses {
		for _, h := range c.HostStatuses {
			sa := h.Address.SocketAddress
			if sa.Address == "" {
				continue
			}
			st := h.HealthStatus
			host := Host{
				Cluster: c.Name, Hostname: h.Hostname,
				Address: net.JoinHostPort(sa.Address, strconv.Itoa(sa.PortValue)),
				Healthy: !st.FailedActive && !st.FailedOutlier && !st.Pending &&
					(st.EDS == "" || st.EDS == "HEALTHY" || st.EDS == "UNKNOWN"),
			}
			for _, s := range h.Stats {
				v, _ := strconv.ParseUint(s.Value, 10, 64)
				switch s.Name {
				case "rq_total":
					host.Requests = v
				case "rq_success":
					host.Success = v
				case "rq_error":
					host.Errors = v
				case "rq_active":
					host.Active = v
				}
			}
			out = append(out, host)
		}
	}
	return out, nil
}

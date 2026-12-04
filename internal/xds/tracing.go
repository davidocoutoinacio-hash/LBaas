package xds

import (
	"fmt"
	"net"
	"strconv"
	"time"

	cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpoint "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	trace "github.com/envoyproxy/go-control-plane/envoy/config/trace/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	upstreams "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

const tracingCluster = "octohorse_otlp"

// Tracing exports request traces over OTLP/gRPC. It is a node setting, not
// part of the tenant configuration, so tenants cannot choose destinations.
type Tracing struct {
	Host    string
	Port    int
	Percent float64
}

// ParseTracing reads the node options.
func ParseTracing(address string, percent float64) (*Tracing, error) {
	host, p, err := net.SplitHostPort(address)
	port, perr := strconv.Atoi(p)
	if err != nil || perr != nil || host == "" || port < 1 || port > 65535 {
		return nil, fmt.Errorf("collector address must be host:port")
	}
	if !(percent > 0 && percent <= 100) {
		return nil, fmt.Errorf("trace sample must be a percentage above 0")
	}
	return &Tracing{host, port, percent}, nil
}

func (t *Tracing) cluster() *cluster.Cluster {
	options := &upstreams.HttpProtocolOptions{UpstreamProtocolOptions: &upstreams.HttpProtocolOptions_ExplicitHttpConfig_{
		ExplicitHttpConfig: &upstreams.HttpProtocolOptions_ExplicitHttpConfig{
			ProtocolConfig: &upstreams.HttpProtocolOptions_ExplicitHttpConfig_Http2ProtocolOptions{Http2ProtocolOptions: &core.Http2ProtocolOptions{}},
		},
	}}
	return &cluster.Cluster{
		Name:                          tracingCluster,
		ConnectTimeout:                durationpb.New(2 * time.Second),
		ClusterDiscoveryType:          &cluster.Cluster_Type{Type: cluster.Cluster_STRICT_DNS},
		TypedExtensionProtocolOptions: map[string]*anypb.Any{"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": mustAny(options)},
		LoadAssignment: &endpoint.ClusterLoadAssignment{ClusterName: tracingCluster, Endpoints: []*endpoint.LocalityLbEndpoints{{
			LbEndpoints: []*endpoint.LbEndpoint{{HostIdentifier: &endpoint.LbEndpoint_Endpoint{Endpoint: &endpoint.Endpoint{
				Address: socketAddress(t.Host, t.Port, core.SocketAddress_TCP),
			}}}},
		}}},
	}
}

func (t *Tracing) manager() *hcm.HttpConnectionManager_Tracing {
	provider := &trace.OpenTelemetryConfig{ServiceName: "octohorse", GrpcService: &core.GrpcService{
		TargetSpecifier: &core.GrpcService_EnvoyGrpc_{EnvoyGrpc: &core.GrpcService_EnvoyGrpc{ClusterName: tracingCluster}},
		Timeout:         durationpb.New(time.Second),
	}}
	return &hcm.HttpConnectionManager_Tracing{
		RandomSampling: &typev3.Percent{Value: t.Percent},
		Provider:       &trace.Tracing_Http{Name: "envoy.tracers.opentelemetry", ConfigType: &trace.Tracing_Http_TypedConfig{TypedConfig: mustAny(provider)}},
	}
}

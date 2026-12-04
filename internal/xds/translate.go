// Package xds translates the OctoHorse model into Envoy resources and serves
// them to the local proxy.
package xds

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpoint "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listener "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	rbacv3 "github.com/envoyproxy/go-control-plane/envoy/config/rbac/v3"
	route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	ratelimit "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/local_ratelimit/v3"
	rbac "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	router "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	tlsinspector "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tcpproxy "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	udpproxy "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/udp/udp_proxy/v3"
	quicv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/quic/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	upstreams "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	matcher "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cache "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/wellknown"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
)

// Certificate is PEM material for one TLS secret.
type Certificate struct {
	CertPEM []byte
	KeyPEM  []byte
}

// Options carries node-local inputs that are not part of the user model.
type Options struct {
	// Secrets maps SecretName results to certificates.
	Secrets map[string]Certificate
	// ACMESocket is the Unix socket answering HTTP-01 challenges.
	ACMESocket string
	// Weights overrides backend weights: pool -> backend -> weight.
	Weights map[string]map[string]int
	// Addresses holds the resolved addresses of backend host names.
	Addresses map[string][]netip.Addr
	// Tracing, if set, exports request traces to a collector.
	Tracing *Tracing
	// SystemCA verifies upstream TLS when a pool has no CA file.
	SystemCA string
}

const (
	acmeCluster   = "octohorse_acme"
	acmePrefix    = "/.well-known/acme-challenge/"
	filterRBAC    = "envoy.filters.http.rbac"
	filterLimit   = "envoy.filters.http.local_ratelimit"
	bufferLimit   = 32 << 10
	defaultCAFile = "/etc/ssl/certs/ca-certificates.crt"
)

// SecretName identifies the certificate of a listener domain. The domain is
// empty for listeners in files mode.
func SecretName(listenerName, domain string) string {
	return "cert/" + listenerName + "/" + strings.ToLower(domain)
}

// ClusterName is the Envoy cluster name of a pool.
func ClusterName(pool string) string { return "pool_" + pool }

func mustAny(m proto.Message) *anypb.Any {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		panic(err) // only generated types reach this point
	}
	return &anypb.Any{TypeUrl: "type.googleapis.com/" + string(m.ProtoReflect().Descriptor().FullName()), Value: b}
}

func dur(d model.Duration) *durationpb.Duration { return durationpb.New(d.D()) }
func secs(n int) *durationpb.Duration           { return durationpb.New(time.Duration(n) * time.Second) }
func u32(n int) *wrapperspb.UInt32Value         { return wrapperspb.UInt32(uint32(n)) }

func adsSource() *core.ConfigSource {
	return &core.ConfigSource{
		ResourceApiVersion:    core.ApiVersion_V3,
		ConfigSourceSpecifier: &core.ConfigSource_Ads{Ads: &core.AggregatedConfigSource{}},
	}
}

func socketAddress(host string, port int, protocol core.SocketAddress_Protocol) *core.Address {
	return &core.Address{Address: &core.Address_SocketAddress{SocketAddress: &core.SocketAddress{
		Protocol: protocol, Address: host,
		PortSpecifier: &core.SocketAddress_PortValue{PortValue: uint32(port)},
	}}}
}

// Build renders a snapshot for a validated configuration.
func Build(c *model.Config, o Options) (*cache.Snapshot, error) {
	var clusters, endpoints, routes, listeners, secrets []types.Resource

	udpOnly := map[string]bool{}
	for _, l := range c.Listeners {
		if l.Protocol == model.ProtoUDP {
			udpOnly[l.Pool] = true
		}
	}
	for i := range c.Pools {
		cl, cla, err := buildCluster(&c.Pools[i], udpOnly[c.Pools[i].Name], o)
		if err != nil {
			return nil, err
		}
		clusters = append(clusters, cl)
		endpoints = append(endpoints, cla)
	}

	needACME := false
	for _, l := range c.Listeners {
		if l.TLS != nil && l.TLS.Mode == model.TLSAuto {
			needACME = o.ACMESocket != ""
		}
	}
	if needACME {
		clusters = append(clusters, buildACMECluster(o.ACMESocket))
	}

	if o.Tracing != nil {
		clusters = append(clusters, o.Tracing.cluster())
	}

	used := map[string]bool{}
	for i := range c.Listeners {
		l := &c.Listeners[i]
		var (
			res *listener.Listener
			err error
		)
		switch l.Protocol {
		case model.ProtoHTTP, model.ProtoHTTPS:
			res, err = buildHTTPListener(l, used, o.Tracing)
			if err == nil {
				routes = append(routes, buildRouteConfig(c, l, needACME))
				if l.HTTP3 {
					listeners = append(listeners, buildHTTP3Listener(l, o.Tracing))
				}
			}
		case model.ProtoTCP:
			res = buildTCPListener(c, l)
		case model.ProtoUDP:
			res = buildUDPListener(l)
		}
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, res)
	}

	names := make([]string, 0, len(used))
	for n := range used {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		crt, ok := o.Secrets[n]
		if !ok {
			return nil, fmt.Errorf("no certificate available for %s", n)
		}
		secrets = append(secrets, &tlsv3.Secret{Name: n, Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
			CertificateChain: inline(crt.CertPEM),
			PrivateKey:       inline(crt.KeyPEM),
		}}})
	}

	return snapshot(map[resource.Type][]types.Resource{
		resource.ClusterType:  clusters,
		resource.EndpointType: endpoints,
		resource.ListenerType: listeners,
		resource.RouteType:    routes,
		resource.SecretType:   secrets,
	})
}

// snapshot versions every resource type by its content, so a weight change only
// resends endpoints. Dependent types include the version of their parent,
// because Envoy expects them again whenever the parent changes.
func snapshot(res map[resource.Type][]types.Resource) (*cache.Snapshot, error) {
	digest := func(rs []types.Resource, seed string) (string, error) {
		parts := make([]string, 0, len(rs))
		for _, r := range rs {
			b, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
			if err != nil {
				return "", err
			}
			parts = append(parts, string(b))
		}
		sort.Strings(parts)
		h := fnv.New64a()
		h.Write([]byte(seed))
		for _, p := range parts {
			fmt.Fprintf(h, "%d:", len(p))
			h.Write([]byte(p))
		}
		return strconv.FormatUint(h.Sum64(), 16), nil
	}
	snap, err := cache.NewSnapshot("0", res)
	if err != nil {
		return nil, err
	}
	versions := map[resource.Type]string{}
	for _, t := range []struct{ typ, parent resource.Type }{
		{resource.ClusterType, ""}, {resource.ListenerType, ""},
		{resource.EndpointType, resource.ClusterType},
		{resource.RouteType, resource.ListenerType},
		{resource.SecretType, resource.ListenerType},
	} {
		v, err := digest(res[t.typ], versions[t.parent])
		if err != nil {
			return nil, err
		}
		versions[t.typ] = v
		snap.Resources[cache.GetResponseType(t.typ)].Version = v
	}
	if err := snap.Consistent(); err != nil {
		return nil, fmt.Errorf("inconsistent snapshot: %w", err)
	}
	return snap, nil
}

func inline(b []byte) *core.DataSource {
	return &core.DataSource{Specifier: &core.DataSource_InlineBytes{InlineBytes: b}}
}

func buildCluster(p *model.Pool, udp bool, o Options) (*cluster.Cluster, *endpoint.ClusterLoadAssignment, error) {
	name := ClusterName(p.Name)
	cl := &cluster.Cluster{
		Name:                          name,
		ConnectTimeout:                dur(p.ConnectTimeout),
		PerConnectionBufferLimitBytes: wrapperspb.UInt32(bufferLimit),
		// Removed backends leave immediately; in-flight requests still finish.
		IgnoreHealthOnHostRemoval: true,
		CommonLbConfig: &cluster.Cluster_CommonLbConfig{
			// Never send traffic to backends known to be unhealthy.
			HealthyPanicThreshold: &typev3.Percent{Value: 0},
		},
		CircuitBreakers: &cluster.CircuitBreakers{Thresholds: []*cluster.CircuitBreakers_Thresholds{{
			MaxConnections:     u32(p.Circuit.MaxConnections),
			MaxPendingRequests: u32(p.Circuit.MaxPendingRequests),
			MaxRequests:        u32(p.Circuit.MaxRequests),
			MaxRetries:         u32(p.Circuit.MaxRetries),
		}}},
		OutlierDetection: &cluster.OutlierDetection{
			Consecutive_5Xx:    u32(p.Outlier.Consecutive5xx),
			BaseEjectionTime:   dur(p.Outlier.BaseEjectionTime),
			MaxEjectionPercent: u32(p.Outlier.MaxEjectionPercent),
		},
	}

	switch p.Algorithm {
	case model.AlgoRoundRobin:
		cl.LbPolicy = cluster.Cluster_ROUND_ROBIN
	case model.AlgoLeastRequest:
		cl.LbPolicy = cluster.Cluster_LEAST_REQUEST
	case model.AlgoRandom:
		cl.LbPolicy = cluster.Cluster_RANDOM
	case model.AlgoRingHash:
		cl.LbPolicy = cluster.Cluster_RING_HASH
	case model.AlgoMaglev:
		cl.LbPolicy = cluster.Cluster_MAGLEV
	}

	if h := p.HealthCheck; h != nil && !udp {
		hc := &core.HealthCheck{
			Interval:           dur(h.Interval),
			Timeout:            dur(h.Timeout),
			UnhealthyThreshold: u32(h.UnhealthyAfter),
			HealthyThreshold:   u32(h.HealthyAfter),
			// Without these Envoy checks idle or failed clusters only once a minute.
			NoTrafficInterval: dur(h.Interval),
			UnhealthyInterval: dur(h.Interval),
		}
		if h.Type == "tcp" {
			hc.HealthChecker = &core.HealthCheck_TcpHealthCheck_{TcpHealthCheck: &core.HealthCheck_TcpHealthCheck{}}
		} else {
			http := &core.HealthCheck_HttpHealthCheck{Path: h.Path}
			if p.Protocol == "http2" {
				http.CodecClientType = typev3.CodecClientType_HTTP2
			}
			if p.TLS != nil {
				http.Host = p.TLS.ServerName
			}
			hc.HealthChecker = &core.HealthCheck_HttpHealthCheck_{HttpHealthCheck: http}
		}
		cl.HealthChecks = []*core.HealthCheck{hc}
	}

	explicit := &upstreams.HttpProtocolOptions_ExplicitHttpConfig{}
	if p.Protocol == "http2" {
		explicit.ProtocolConfig = &upstreams.HttpProtocolOptions_ExplicitHttpConfig_Http2ProtocolOptions{
			Http2ProtocolOptions: &core.Http2ProtocolOptions{MaxConcurrentStreams: u32(100)},
		}
	} else {
		explicit.ProtocolConfig = &upstreams.HttpProtocolOptions_ExplicitHttpConfig_HttpProtocolOptions{
			HttpProtocolOptions: &core.Http1ProtocolOptions{},
		}
	}
	cl.TypedExtensionProtocolOptions = map[string]*anypb.Any{
		"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": mustAny(&upstreams.HttpProtocolOptions{
			UpstreamProtocolOptions: &upstreams.HttpProtocolOptions_ExplicitHttpConfig_{ExplicitHttpConfig: explicit},
		}),
	}

	if p.TLS != nil {
		ca := p.TLS.CAFile
		if ca == "" {
			ca = o.SystemCA
		}
		if ca == "" {
			ca = defaultCAFile
		}
		up := &tlsv3.UpstreamTlsContext{
			Sni: p.TLS.ServerName,
			CommonTlsContext: &tlsv3.CommonTlsContext{
				TlsParams: &tlsv3.TlsParameters{TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2},
				ValidationContextType: &tlsv3.CommonTlsContext_ValidationContext{ValidationContext: &tlsv3.CertificateValidationContext{
					TrustedCa: &core.DataSource{Specifier: &core.DataSource_Filename{Filename: ca}},
					MatchTypedSubjectAltNames: []*tlsv3.SubjectAltNameMatcher{{
						SanType: tlsv3.SubjectAltNameMatcher_DNS,
						Matcher: &matcher.StringMatcher{MatchPattern: &matcher.StringMatcher_Exact{Exact: p.TLS.ServerName}},
					}},
				}},
			},
		}
		if p.Protocol == "http2" {
			up.CommonTlsContext.AlpnProtocols = []string{"h2"}
		}
		cl.TransportSocket = &core.TransportSocket{
			Name:       "envoy.transport_sockets.tls",
			ConfigType: &core.TransportSocket_TypedConfig{TypedConfig: mustAny(up)},
		}
	}

	transport := core.SocketAddress_TCP
	if udp {
		transport = core.SocketAddress_UDP
	}
	var eps []*endpoint.LbEndpoint
	seen := map[netip.AddrPort]bool{}
	for _, b := range p.Backends {
		host, port, err := model.SplitAddress(b.Address)
		if err != nil {
			return nil, nil, err
		}
		weight := b.Weight
		if w, ok := o.Weights[p.Name][b.Name]; ok && w > 0 {
			weight = w
		}
		addresses, hostname := o.Addresses[host], host
		if ip, err := netip.ParseAddr(host); err == nil {
			addresses, hostname = []netip.Addr{ip}, ""
		}
		// A name that does not resolve yet contributes no endpoint.
		for _, ip := range addresses {
			key := netip.AddrPortFrom(ip, uint16(port))
			if seen[key] {
				continue // two names for one server
			}
			seen[key] = true
			ep := &endpoint.LbEndpoint{
				LoadBalancingWeight: u32(weight),
				HostIdentifier: &endpoint.LbEndpoint_Endpoint{Endpoint: &endpoint.Endpoint{
					Address: socketAddress(ip.String(), port, transport), Hostname: hostname,
				}},
			}
			if b.Drain {
				ep.HealthStatus = core.HealthStatus_DRAINING
			}
			eps = append(eps, ep)
		}
	}
	cla := &endpoint.ClusterLoadAssignment{ClusterName: name}
	if len(eps) > 0 {
		cla.Endpoints = []*endpoint.LocalityLbEndpoints{{LbEndpoints: eps}}
	}
	cl.ClusterDiscoveryType = &cluster.Cluster_Type{Type: cluster.Cluster_EDS}
	cl.EdsClusterConfig = &cluster.Cluster_EdsClusterConfig{EdsConfig: adsSource()}
	return cl, cla, nil
}

func buildACMECluster(socket string) *cluster.Cluster {
	return &cluster.Cluster{
		Name:                 acmeCluster,
		ConnectTimeout:       secs(2),
		ClusterDiscoveryType: &cluster.Cluster_Type{Type: cluster.Cluster_STATIC},
		LoadAssignment: &endpoint.ClusterLoadAssignment{
			ClusterName: acmeCluster,
			Endpoints: []*endpoint.LocalityLbEndpoints{{LbEndpoints: []*endpoint.LbEndpoint{{
				HostIdentifier: &endpoint.LbEndpoint_Endpoint{Endpoint: &endpoint.Endpoint{
					Address: &core.Address{Address: &core.Address_Pipe{Pipe: &core.Pipe{Path: socket}}},
				}},
			}}}},
		},
	}
}

// connectionManager holds the HTTP behaviour shared by TCP and QUIC listeners.
func connectionManager(l *model.Listener, tracing *Tracing) *hcm.HttpConnectionManager {
	manager := &hcm.HttpConnectionManager{
		StatPrefix: l.Name,
		CodecType:  hcm.HttpConnectionManager_AUTO,
		RouteSpecifier: &hcm.HttpConnectionManager_Rds{Rds: &hcm.Rds{
			RouteConfigName: l.Name, ConfigSource: adsSource(),
		}},
		ServerName: "octohorse",
		// Client-supplied forwarding headers are not trusted.
		UseRemoteAddress:             wrapperspb.Bool(true),
		NormalizePath:                wrapperspb.Bool(true),
		MergeSlashes:                 true,
		PathWithEscapedSlashesAction: hcm.HttpConnectionManager_REJECT_REQUEST,
		StripPortMode:                &hcm.HttpConnectionManager_StripAnyHostPort{StripAnyHostPort: true},
		// Bounds against slow or abusive clients.
		RequestHeadersTimeout: secs(10),
		StreamIdleTimeout:     secs(300),
		CommonHttpProtocolOptions: &core.HttpProtocolOptions{
			IdleTimeout:                  secs(900),
			MaxHeadersCount:              u32(100),
			HeadersWithUnderscoresAction: core.HttpProtocolOptions_REJECT_REQUEST,
		},
		Http2ProtocolOptions: &core.Http2ProtocolOptions{
			MaxConcurrentStreams:        u32(100),
			InitialStreamWindowSize:     u32(64 << 10),
			InitialConnectionWindowSize: u32(1 << 20),
		},
		UpgradeConfigs: []*hcm.HttpConnectionManager_UpgradeConfig{{UpgradeType: "websocket"}},
		HttpFilters: []*hcm.HttpFilter{
			{Name: filterRBAC, ConfigType: &hcm.HttpFilter_TypedConfig{TypedConfig: mustAny(&rbac.RBAC{})}},
			{Name: filterLimit, ConfigType: &hcm.HttpFilter_TypedConfig{TypedConfig: mustAny(&ratelimit.LocalRateLimit{StatPrefix: "limit"})}},
			{Name: wellknown.Router, ConfigType: &hcm.HttpFilter_TypedConfig{TypedConfig: mustAny(&router.Router{})}},
		},
	}
	if tracing != nil {
		manager.Tracing = tracing.manager()
	}
	return manager
}

func managerFilter(m *hcm.HttpConnectionManager) []*listener.Filter {
	return []*listener.Filter{{Name: wellknown.HTTPConnectionManager, ConfigType: &listener.Filter_TypedConfig{TypedConfig: mustAny(m)}}}
}

func downstreamTLS(secret string, alpn []string) *tlsv3.DownstreamTlsContext {
	return &tlsv3.DownstreamTlsContext{CommonTlsContext: &tlsv3.CommonTlsContext{
		TlsParams:                      &tlsv3.TlsParameters{TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2},
		AlpnProtocols:                  alpn,
		TlsCertificateSdsSecretConfigs: []*tlsv3.SdsSecretConfig{{Name: secret, SdsConfig: adsSource()}},
	}}
}

// buildHTTP3Listener serves QUIC on the UDP port of an https listener, with the
// same routes and certificates.
func buildHTTP3Listener(l *model.Listener, tracing *Tracing) *listener.Listener {
	manager := connectionManager(l, tracing)
	manager.StatPrefix = l.Name + "_h3"
	manager.CodecType = hcm.HttpConnectionManager_HTTP3
	manager.Http2ProtocolOptions, manager.UpgradeConfigs = nil, nil
	manager.Http3ProtocolOptions = &core.Http3ProtocolOptions{QuicProtocolOptions: &core.QuicProtocolOptions{MaxConcurrentStreams: u32(100)}}
	res := &listener.Listener{
		Name:    l.Name + "_h3",
		Address: socketAddress(l.Address, l.Port, core.SocketAddress_UDP),
		UdpListenerConfig: &listener.UdpListenerConfig{
			QuicOptions:            &listener.QuicProtocolOptions{},
			DownstreamSocketConfig: &core.UdpSocketConfig{PreferGro: wrapperspb.Bool(true)},
		},
	}
	chain := func(secret string, match *listener.FilterChainMatch) *listener.FilterChain {
		return &listener.FilterChain{
			Name: secret, FilterChainMatch: match, Filters: managerFilter(manager),
			TransportSocket: &core.TransportSocket{
				Name:       "envoy.transport_sockets.quic",
				ConfigType: &core.TransportSocket_TypedConfig{TypedConfig: mustAny(&quicv3.QuicDownstreamTransport{DownstreamTlsContext: downstreamTLS(secret, nil)})},
			},
		}
	}
	if l.TLS.Mode == model.TLSFiles {
		res.FilterChains = []*listener.FilterChain{chain(SecretName(l.Name, ""), nil)}
		return res
	}
	seen := map[string]bool{}
	for _, d := range l.TLS.Domains {
		if d = strings.ToLower(d); !seen[d] {
			seen[d] = true
			res.FilterChains = append(res.FilterChains, chain(SecretName(l.Name, d), &listener.FilterChainMatch{ServerNames: []string{d}}))
		}
	}
	return res
}

func buildHTTPListener(l *model.Listener, usedSecrets map[string]bool, tracing *Tracing) (*listener.Listener, error) {
	filters := managerFilter(connectionManager(l, tracing))

	res := &listener.Listener{
		Name:                          l.Name,
		Address:                       socketAddress(l.Address, l.Port, core.SocketAddress_TCP),
		PerConnectionBufferLimitBytes: wrapperspb.UInt32(bufferLimit),
	}
	if l.TLS == nil {
		res.FilterChains = []*listener.FilterChain{{Filters: filters}}
		return res, nil
	}

	chain := func(secret string, match *listener.FilterChainMatch) *listener.FilterChain {
		usedSecrets[secret] = true
		down := downstreamTLS(secret, []string{"h2", "http/1.1"})
		return &listener.FilterChain{
			Name:             secret,
			FilterChainMatch: match,
			Filters:          filters,
			TransportSocket: &core.TransportSocket{
				Name:       "envoy.transport_sockets.tls",
				ConfigType: &core.TransportSocket_TypedConfig{TypedConfig: mustAny(down)},
			},
			TransportSocketConnectTimeout: secs(10),
		}
	}
	if l.TLS.Mode == model.TLSFiles {
		res.FilterChains = []*listener.FilterChain{chain(SecretName(l.Name, ""), nil)}
		return res, nil
	}
	res.ListenerFilters = []*listener.ListenerFilter{{
		Name:       wellknown.TLSInspector,
		ConfigType: &listener.ListenerFilter_TypedConfig{TypedConfig: mustAny(&tlsinspector.TlsInspector{})},
	}}
	res.ListenerFiltersTimeout = secs(10)
	seen := map[string]bool{}
	for _, d := range l.TLS.Domains {
		d = strings.ToLower(d)
		if seen[d] {
			continue
		}
		seen[d] = true
		// There is no default chain: unknown server names are refused.
		res.FilterChains = append(res.FilterChains, chain(SecretName(l.Name, d), &listener.FilterChainMatch{ServerNames: []string{d}}))
	}
	return res, nil
}

func buildRouteConfig(c *model.Config, l *model.Listener, needACME bool) *route.RouteConfiguration {
	rc := &route.RouteConfiguration{Name: l.Name}
	byHost := map[string][]*model.Route{}
	for i := range c.Routes {
		r := &c.Routes[i]
		if r.Listener != l.Name {
			continue
		}
		hosts := r.Hosts
		if len(hosts) == 0 {
			hosts = []string{"*"}
		}
		seen := map[string]bool{}
		for _, h := range hosts {
			h = strings.ToLower(h)
			if !seen[h] {
				seen[h] = true
				byHost[h] = append(byHost[h], r)
			}
		}
	}
	challenge := needACME && l.Protocol == model.ProtoHTTP
	if (challenge || l.RedirectToHTTPS) && byHost["*"] == nil {
		byHost["*"] = []*model.Route{}
	}
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for i, h := range hosts {
		rs := byHost[h]
		// The most specific route wins, independently of declaration order.
		sort.SliceStable(rs, func(a, b int) bool {
			if len(rs[a].PathPrefix) != len(rs[b].PathPrefix) {
				return len(rs[a].PathPrefix) > len(rs[b].PathPrefix)
			}
			return len(rs[a].Headers) > len(rs[b].Headers)
		})
		vh := &route.VirtualHost{Name: "vh" + strconv.Itoa(i), Domains: []string{h}}
		if challenge {
			vh.Routes = append(vh.Routes, &route.Route{
				Match:  &route.RouteMatch{PathSpecifier: &route.RouteMatch_Prefix{Prefix: acmePrefix}},
				Action: &route.Route_Route{Route: &route.RouteAction{ClusterSpecifier: &route.RouteAction_Cluster{Cluster: acmeCluster}}},
			})
		}
		for _, r := range rs {
			vh.Routes = append(vh.Routes, buildRoute(c, l, r))
		}
		if l.RedirectToHTTPS {
			vh.Routes = append(vh.Routes, &route.Route{
				Match: &route.RouteMatch{PathSpecifier: &route.RouteMatch_Prefix{Prefix: "/"}},
				Action: &route.Route_Redirect{Redirect: &route.RedirectAction{
					SchemeRewriteSpecifier: &route.RedirectAction_HttpsRedirect{HttpsRedirect: true},
					ResponseCode:           route.RedirectAction_PERMANENT_REDIRECT,
				}},
			})
		}
		rc.VirtualHosts = append(rc.VirtualHosts, vh)
	}
	if l.HTTP3 {
		// Tells clients that the same port also speaks HTTP/3.
		rc.ResponseHeadersToAdd = []*core.HeaderValueOption{{
			Header:       &core.HeaderValue{Key: "alt-svc", Value: fmt.Sprintf(`h3=":%d"; ma=86400`, l.Port)},
			AppendAction: core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		}}
	}
	return rc
}

func buildRoute(c *model.Config, l *model.Listener, r *model.Route) *route.Route {
	match := &route.RouteMatch{}
	switch p := r.PathPrefix; {
	case p == "/" || strings.HasSuffix(p, "/"):
		match.PathSpecifier = &route.RouteMatch_Prefix{Prefix: p}
	default:
		// "/api" matches "/api" and "/api/x" but not "/apix".
		match.PathSpecifier = &route.RouteMatch_PathSeparatedPrefix{PathSeparatedPrefix: p}
	}
	headerNames := make([]string, 0, len(r.Headers))
	for n := range r.Headers {
		headerNames = append(headerNames, n)
	}
	sort.Strings(headerNames)
	for _, n := range headerNames {
		match.Headers = append(match.Headers, &route.HeaderMatcher{
			Name: n,
			HeaderMatchSpecifier: &route.HeaderMatcher_StringMatch{StringMatch: &matcher.StringMatcher{
				MatchPattern: &matcher.StringMatcher_Exact{Exact: r.Headers[n]},
			}},
		})
	}

	action := &route.RouteAction{Timeout: dur(r.Timeout)}
	targets := []string{r.Pool}
	if r.Pool != "" {
		action.ClusterSpecifier = &route.RouteAction_Cluster{Cluster: ClusterName(r.Pool)}
	} else {
		targets = nil
		wc := &route.WeightedCluster{}
		for _, s := range r.Split {
			targets = append(targets, s.Pool)
			wc.Clusters = append(wc.Clusters, &route.WeightedCluster_ClusterWeight{Name: ClusterName(s.Pool), Weight: u32(s.Weight)})
		}
		action.ClusterSpecifier = &route.RouteAction_WeightedClusters{WeightedClusters: wc}
	}
	if r.Retries != nil && r.Retries.Attempts > 0 {
		on := "connect-failure,refused-stream"
		if r.Retries.On5xx {
			on += ",reset,5xx"
		}
		rp := &route.RetryPolicy{
			RetryOn:    on,
			NumRetries: u32(r.Retries.Attempts),
			RetryHostPredicate: []*route.RetryPolicy_RetryHostPredicate{{
				Name: "envoy.retry_host_predicates.previous_hosts",
				ConfigType: &route.RetryPolicy_RetryHostPredicate_TypedConfig{TypedConfig: &anypb.Any{
					TypeUrl: "type.googleapis.com/envoy.extensions.retry.host.previous_hosts.v3.PreviousHostsPredicate",
				}},
			}},
			HostSelectionRetryMaxAttempts: 3,
		}
		if r.Retries.PerTryTimeout > 0 {
			rp.PerTryTimeout = dur(r.Retries.PerTryTimeout)
		}
		action.RetryPolicy = rp
	}

	switch {
	case r.Sticky != nil:
		cookie := &route.RouteAction_HashPolicy_Cookie{
			Name: r.Sticky.Cookie, Ttl: dur(r.Sticky.TTL), Path: "/",
			Attributes: []*route.RouteAction_HashPolicy_CookieAttribute{{Name: "HttpOnly"}, {Name: "SameSite", Value: "Lax"}},
		}
		if l.Protocol == model.ProtoHTTPS {
			cookie.Attributes = append(cookie.Attributes, &route.RouteAction_HashPolicy_CookieAttribute{Name: "Secure"})
		}
		action.HashPolicy = []*route.RouteAction_HashPolicy{{PolicySpecifier: &route.RouteAction_HashPolicy_Cookie_{Cookie: cookie}}}
	default:
		for _, t := range targets {
			if p := c.Pool(t); p != nil && (p.Algorithm == model.AlgoRingHash || p.Algorithm == model.AlgoMaglev) {
				action.HashPolicy = []*route.RouteAction_HashPolicy{{PolicySpecifier: &route.RouteAction_HashPolicy_ConnectionProperties_{
					ConnectionProperties: &route.RouteAction_HashPolicy_ConnectionProperties{SourceIp: true},
				}}}
				break
			}
		}
	}

	out := &route.Route{Name: r.Name, Match: match, Action: &route.Route_Route{Route: action}}
	per := map[string]*anypb.Any{}
	if a := r.Access; a != nil && len(a.Allow)+len(a.Deny) > 0 {
		per[filterRBAC] = mustAny(&rbac.RBACPerRoute{Rbac: &rbac.RBAC{Rules: accessRules(a)}})
	}
	if r.Limit != nil {
		full := &core.RuntimeFractionalPercent{DefaultValue: &typev3.FractionalPercent{Numerator: 100, Denominator: typev3.FractionalPercent_HUNDRED}}
		per[filterLimit] = mustAny(&ratelimit.LocalRateLimit{
			StatPrefix: "route_" + r.Name,
			TokenBucket: &typev3.TokenBucket{
				MaxTokens: uint32(r.Limit.Burst), TokensPerFill: u32(r.Limit.RequestsPerSecond), FillInterval: secs(1),
			},
			FilterEnabled:  full,
			FilterEnforced: full,
		})
	}
	if len(per) > 0 {
		out.TypedPerFilterConfig = per
	}
	return out
}

// accessRules allows a request when its peer address is in the allow list (or
// the list is empty) and not in the deny list. The direct peer address is used,
// so forwarding headers cannot bypass it.
func accessRules(a *model.Access) *rbacv3.RBAC {
	anyOf := func(cidrs []string) *rbacv3.Principal {
		set := &rbacv3.Principal_Set{}
		for _, s := range cidrs {
			p := netip.MustParsePrefix(s).Masked() // validated by the model
			set.Ids = append(set.Ids, &rbacv3.Principal{Identifier: &rbacv3.Principal_DirectRemoteIp{DirectRemoteIp: &core.CidrRange{
				AddressPrefix: p.Addr().String(), PrefixLen: u32(p.Bits()),
			}}})
		}
		return &rbacv3.Principal{Identifier: &rbacv3.Principal_OrIds{OrIds: set}}
	}
	var all []*rbacv3.Principal
	if len(a.Allow) > 0 {
		all = append(all, anyOf(a.Allow))
	}
	if len(a.Deny) > 0 {
		all = append(all, &rbacv3.Principal{Identifier: &rbacv3.Principal_NotId{NotId: anyOf(a.Deny)}})
	}
	return &rbacv3.RBAC{Action: rbacv3.RBAC_ALLOW, Policies: map[string]*rbacv3.Policy{"access": {
		Permissions: []*rbacv3.Permission{{Rule: &rbacv3.Permission_Any{Any: true}}},
		Principals:  []*rbacv3.Principal{{Identifier: &rbacv3.Principal_AndIds{AndIds: &rbacv3.Principal_Set{Ids: all}}}},
	}}}
}

func buildTCPListener(c *model.Config, l *model.Listener) *listener.Listener {
	cfg := &tcpproxy.TcpProxy{
		StatPrefix:         l.Name,
		ClusterSpecifier:   &tcpproxy.TcpProxy_Cluster{Cluster: ClusterName(l.Pool)},
		IdleTimeout:        secs(3600),
		MaxConnectAttempts: u32(3),
	}
	if p := c.Pool(l.Pool); p != nil && (p.Algorithm == model.AlgoRingHash || p.Algorithm == model.AlgoMaglev) {
		cfg.HashPolicy = []*typev3.HashPolicy{{PolicySpecifier: &typev3.HashPolicy_SourceIp_{SourceIp: &typev3.HashPolicy_SourceIp{}}}}
	}
	return &listener.Listener{
		Name:                          l.Name,
		Address:                       socketAddress(l.Address, l.Port, core.SocketAddress_TCP),
		PerConnectionBufferLimitBytes: wrapperspb.UInt32(bufferLimit),
		FilterChains: []*listener.FilterChain{{Filters: []*listener.Filter{{
			Name: wellknown.TCPProxy, ConfigType: &listener.Filter_TypedConfig{TypedConfig: mustAny(cfg)},
		}}}},
	}
}

func buildUDPListener(l *model.Listener) *listener.Listener {
	cfg := &udpproxy.UdpProxyConfig{
		StatPrefix:  l.Name,
		IdleTimeout: secs(60),
		// The replacement, "matcher", is still marked work-in-progress by Envoy
		// and outside its security support, so the stable field is used.
		//lint:ignore SA1019 see above
		RouteSpecifier: &udpproxy.UdpProxyConfig_Cluster{Cluster: ClusterName(l.Pool)},
	}
	return &listener.Listener{
		Name:    l.Name,
		Address: socketAddress(l.Address, l.Port, core.SocketAddress_UDP),
		ListenerFilters: []*listener.ListenerFilter{{
			Name: "envoy.filters.udp_listener.udp_proxy", ConfigType: &listener.ListenerFilter_TypedConfig{TypedConfig: mustAny(cfg)},
		}},
	}
}

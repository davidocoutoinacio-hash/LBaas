// Package model defines the OctoHorse declarative configuration. It is the
// public contract of the platform and deliberately independent of Envoy.
package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/geo"
	"gopkg.in/yaml.v3"
)

// APIVersion is the configuration schema version.
const APIVersion = "octohorse/v1"

// Listener protocols.
const (
	ProtoHTTP  = "http"
	ProtoHTTPS = "https"
	ProtoTCP   = "tcp"
	ProtoUDP   = "udp"
)

// Load balancing algorithms.
const (
	AlgoRoundRobin   = "round_robin"
	AlgoLeastRequest = "least_request"
	AlgoRandom       = "random"
	AlgoRingHash     = "ring_hash"
	AlgoMaglev       = "maglev"
)

// TLS modes.
const (
	TLSAuto       = "auto"
	TLSSelfSigned = "selfsigned"
	TLSFiles      = "files"
)

// Adaptive modes.
const (
	AdaptiveOff    = "off"
	AdaptiveShadow = "shadow"
	AdaptiveActive = "active"
)

// Duration is a time.Duration written as a string such as "5s".
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.D().String()) }

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return d.D().String(), nil }

func (d *Duration) parse(s string) error {
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	*d = Duration(v)
	return nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"5s\"")
	}
	return d.parse(s)
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error { return d.parse(n.Value) }

// Config is the desired state of one load balancer.
type Config struct {
	APIVersion string     `json:"apiVersion" yaml:"apiVersion"`
	Listeners  []Listener `json:"listeners,omitempty" yaml:"listeners,omitempty"`
	Routes     []Route    `json:"routes,omitempty" yaml:"routes,omitempty"`
	Pools      []Pool     `json:"pools,omitempty" yaml:"pools,omitempty"`
	Adaptive   Adaptive   `json:"adaptive,omitempty" yaml:"adaptive,omitempty"`
}

// Listener is a public entry point.
type Listener struct {
	Name     string `json:"name" yaml:"name"`
	Protocol string `json:"protocol" yaml:"protocol"`
	Address  string `json:"address,omitempty" yaml:"address,omitempty"`
	Port     int    `json:"port" yaml:"port"`
	TLS      *TLS   `json:"tls,omitempty" yaml:"tls,omitempty"`
	// RedirectToHTTPS makes an http listener answer with a permanent redirect.
	RedirectToHTTPS bool `json:"redirectToHTTPS,omitempty" yaml:"redirectToHTTPS,omitempty"`
	// HTTP3 also serves QUIC on the same port of an https listener.
	HTTP3 bool `json:"http3,omitempty" yaml:"http3,omitempty"`
	// Pool is the destination of tcp and udp listeners.
	Pool string `json:"pool,omitempty" yaml:"pool,omitempty"`
}

// TLS configures termination on an https listener.
type TLS struct {
	Mode     string   `json:"mode" yaml:"mode"`
	Domains  []string `json:"domains,omitempty" yaml:"domains,omitempty"`
	Email    string   `json:"email,omitempty" yaml:"email,omitempty"`
	CertFile string   `json:"certFile,omitempty" yaml:"certFile,omitempty"`
	KeyFile  string   `json:"keyFile,omitempty" yaml:"keyFile,omitempty"`
}

// Route maps HTTP requests to pools.
type Route struct {
	Name       string            `json:"name" yaml:"name"`
	Listener   string            `json:"listener" yaml:"listener"`
	Hosts      []string          `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	PathPrefix string            `json:"pathPrefix,omitempty" yaml:"pathPrefix,omitempty"`
	Headers    map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	// Pool is the single destination; Split distributes between several pools
	// (canary and blue-green releases). Exactly one of the two is set.
	Pool    string       `json:"pool,omitempty" yaml:"pool,omitempty"`
	Split   []WeightedTo `json:"split,omitempty" yaml:"split,omitempty"`
	Timeout Duration     `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	Retries *Retries     `json:"retries,omitempty" yaml:"retries,omitempty"`
	Sticky  *Sticky      `json:"sticky,omitempty" yaml:"sticky,omitempty"`
	Limit   *RateLimit   `json:"rateLimit,omitempty" yaml:"rateLimit,omitempty"`
	Access  *Access      `json:"access,omitempty" yaml:"access,omitempty"`
}

// WeightedTo is one share of a traffic split.
type WeightedTo struct {
	Pool   string `json:"pool" yaml:"pool"`
	Weight int    `json:"weight" yaml:"weight"`
}

// Retries configures request retries. By default only failures that happen
// before the backend processed the request are retried.
type Retries struct {
	Attempts      int      `json:"attempts" yaml:"attempts"`
	PerTryTimeout Duration `json:"perTryTimeout,omitempty" yaml:"perTryTimeout,omitempty"`
	// On5xx also retries server errors. Enable only for idempotent routes.
	On5xx bool `json:"on5xx,omitempty" yaml:"on5xx,omitempty"`
}

// Sticky pins a client to a backend using a cookie. It requires the pool to use
// ring_hash or maglev.
type Sticky struct {
	Cookie string   `json:"cookie" yaml:"cookie"`
	TTL    Duration `json:"ttl,omitempty" yaml:"ttl,omitempty"`
}

// RateLimit is a token bucket applied by each proxy node to the whole route.
type RateLimit struct {
	RequestsPerSecond int `json:"requestsPerSecond" yaml:"requestsPerSecond"`
	Burst             int `json:"burst,omitempty" yaml:"burst,omitempty"`
}

// Access restricts a route by client address. Deny wins over allow; a non-empty
// allow list rejects everything it does not contain.
type Access struct {
	Allow []string `json:"allow,omitempty" yaml:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty" yaml:"deny,omitempty"`
}

// Pool is a group of interchangeable backends.
type Pool struct {
	Name           string       `json:"name" yaml:"name"`
	Algorithm      string       `json:"algorithm,omitempty" yaml:"algorithm,omitempty"`
	Protocol       string       `json:"protocol,omitempty" yaml:"protocol,omitempty"` // http1 or http2
	TLS            *UpstreamTLS `json:"tls,omitempty" yaml:"tls,omitempty"`
	ConnectTimeout Duration     `json:"connectTimeout,omitempty" yaml:"connectTimeout,omitempty"`
	HealthCheck    *HealthCheck `json:"healthCheck,omitempty" yaml:"healthCheck,omitempty"`
	Outlier        *Outlier     `json:"outlier,omitempty" yaml:"outlier,omitempty"`
	Circuit        *Circuit     `json:"circuit,omitempty" yaml:"circuit,omitempty"`
	Backends       []Backend    `json:"backends,omitempty" yaml:"backends,omitempty"`
	Autoscale      *Autoscale   `json:"autoscale,omitempty" yaml:"autoscale,omitempty"`
}

// Autoscale asks for capacity recommendations. OctoHorse does not create
// servers; recommendations reach external automation through alerts.
type Autoscale struct {
	TargetRPS int `json:"targetRequestsPerSecond" yaml:"targetRequestsPerSecond"` // per backend
	Min       int `json:"min" yaml:"min"`
	Max       int `json:"max" yaml:"max"`
}

// UpstreamTLS encrypts and authenticates the connection to backends.
type UpstreamTLS struct {
	ServerName string `json:"serverName" yaml:"serverName"`
	CAFile     string `json:"caFile,omitempty" yaml:"caFile,omitempty"`
}

// HealthCheck is active checking performed by the proxy.
type HealthCheck struct {
	Type           string   `json:"type,omitempty" yaml:"type,omitempty"` // http or tcp
	Path           string   `json:"path,omitempty" yaml:"path,omitempty"`
	Interval       Duration `json:"interval,omitempty" yaml:"interval,omitempty"`
	Timeout        Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	UnhealthyAfter int      `json:"unhealthyAfter,omitempty" yaml:"unhealthyAfter,omitempty"`
	HealthyAfter   int      `json:"healthyAfter,omitempty" yaml:"healthyAfter,omitempty"`
}

// Outlier is passive checking based on live traffic.
type Outlier struct {
	Consecutive5xx     int      `json:"consecutive5xx,omitempty" yaml:"consecutive5xx,omitempty"`
	BaseEjectionTime   Duration `json:"baseEjectionTime,omitempty" yaml:"baseEjectionTime,omitempty"`
	MaxEjectionPercent int      `json:"maxEjectionPercent,omitempty" yaml:"maxEjectionPercent,omitempty"`
}

// Circuit bounds the load placed on a pool.
type Circuit struct {
	MaxConnections     int `json:"maxConnections,omitempty" yaml:"maxConnections,omitempty"`
	MaxPendingRequests int `json:"maxPendingRequests,omitempty" yaml:"maxPendingRequests,omitempty"`
	MaxRequests        int `json:"maxRequests,omitempty" yaml:"maxRequests,omitempty"`
	MaxRetries         int `json:"maxRetries,omitempty" yaml:"maxRetries,omitempty"`
}

// Backend is one application instance.
type Backend struct {
	Name    string `json:"name" yaml:"name"`
	Address string `json:"address" yaml:"address"` // host:port
	Weight  int    `json:"weight,omitempty" yaml:"weight,omitempty"`
	Drain   bool   `json:"drain,omitempty" yaml:"drain,omitempty"`
	// Location places the backend on the map; a known region is enough.
	Location *geo.Location `json:"location,omitempty" yaml:"location,omitempty"`
}

// Adaptive configures Adaptive Traffic Intelligence.
type Adaptive struct {
	Mode     string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Interval Duration `json:"interval,omitempty" yaml:"interval,omitempty"`
}

// Empty returns a valid configuration with no resources.
func Empty() *Config {
	c := &Config{APIVersion: APIVersion}
	c.ApplyDefaults()
	return c
}

// MaxDocumentSize bounds configuration documents accepted from any source.
const MaxDocumentSize = 4 << 20

// Parse reads YAML or JSON (a YAML subset), rejects unknown fields, applies
// defaults and validates.
func Parse(data []byte) (*Config, error) {
	if len(data) > MaxDocumentSize {
		return nil, fmt.Errorf("configuration exceeds %d bytes", MaxDocumentSize)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		if err == io.EOF {
			return nil, fmt.Errorf("configuration is empty")
		}
		return nil, fmt.Errorf("parse configuration: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("configuration must contain a single document")
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Clone returns a deep copy.
func (c *Config) Clone() *Config {
	b, err := json.Marshal(c)
	if err != nil {
		panic(err) // the model contains only marshalable types
	}
	var out Config
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return &out
}

// Revision identifies the content of a configuration.
func (c *Config) Revision() string {
	b, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// YAML renders the configuration.
func (c *Config) YAML() ([]byte, error) { return yaml.Marshal(c) }

// Pool returns the pool with the given name.
func (c *Config) Pool(name string) *Pool {
	for i := range c.Pools {
		if c.Pools[i].Name == name {
			return &c.Pools[i]
		}
	}
	return nil
}

// Listener returns the listener with the given name.
func (c *Config) Listener(name string) *Listener {
	for i := range c.Listeners {
		if c.Listeners[i].Name == name {
			return &c.Listeners[i]
		}
	}
	return nil
}

func def[T comparable](v *T, d T) {
	var zero T
	if *v == zero {
		*v = d
	}
}

// ApplyDefaults fills unset fields. It is idempotent.
func (c *Config) ApplyDefaults() {
	def(&c.APIVersion, APIVersion)
	def(&c.Adaptive.Mode, AdaptiveOff)
	def(&c.Adaptive.Interval, Duration(10*time.Second))
	for i := range c.Listeners {
		l := &c.Listeners[i]
		def(&l.Protocol, ProtoHTTP)
		def(&l.Address, "0.0.0.0")
		if l.TLS != nil {
			def(&l.TLS.Mode, TLSAuto)
		}
	}
	for i := range c.Routes {
		r := &c.Routes[i]
		def(&r.PathPrefix, "/")
		def(&r.Timeout, Duration(30*time.Second))
		if r.Retries == nil {
			r.Retries = &Retries{Attempts: 2}
		}
		if r.Limit != nil {
			def(&r.Limit.Burst, r.Limit.RequestsPerSecond)
		}
		if r.Sticky != nil {
			def(&r.Sticky.TTL, Duration(time.Hour))
		}
	}
	for i := range c.Pools {
		p := &c.Pools[i]
		def(&p.Algorithm, AlgoLeastRequest)
		def(&p.Protocol, "http1")
		def(&p.ConnectTimeout, Duration(3*time.Second))
		if p.HealthCheck != nil {
			h := p.HealthCheck
			def(&h.Type, "http")
			if h.Type == "http" {
				def(&h.Path, "/healthz")
			}
			def(&h.Interval, Duration(5*time.Second))
			def(&h.Timeout, Duration(2*time.Second))
			def(&h.UnhealthyAfter, 3)
			def(&h.HealthyAfter, 2)
		}
		if p.Outlier == nil {
			p.Outlier = &Outlier{}
		}
		def(&p.Outlier.Consecutive5xx, 5)
		def(&p.Outlier.BaseEjectionTime, Duration(30*time.Second))
		def(&p.Outlier.MaxEjectionPercent, 50)
		if p.Circuit == nil {
			p.Circuit = &Circuit{}
		}
		def(&p.Circuit.MaxConnections, 4096)
		def(&p.Circuit.MaxPendingRequests, 4096)
		def(&p.Circuit.MaxRequests, 8192)
		def(&p.Circuit.MaxRetries, 64)
		for j := range p.Backends {
			def(&p.Backends[j].Weight, 100)
		}
	}
}

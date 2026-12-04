package model

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Size limits keep a single document from exhausting a node.
const (
	maxListeners = 64
	maxRoutes    = 2000
	maxPools     = 1000
	maxBackends  = 1000
	maxWeight    = 1000
)

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$`)
	hostRe   = regexp.MustCompile(`^(\*\.)?([a-zA-Z0-9_]([a-zA-Z0-9_-]{0,62})?)(\.[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,62})?)*$`)
	headerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`)
	tokenRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

type checker struct{ errs []error }

func (k *checker) addf(format string, args ...any) {
	if len(k.errs) < 50 {
		k.errs = append(k.errs, fmt.Errorf(format, args...))
	}
}

func (k *checker) name(kind, name string, seen map[string]bool) {
	if !nameRe.MatchString(name) {
		k.addf("%s name %q: use 1-64 characters of a-z, 0-9, '-' or '_'", kind, name)
	}
	if seen[name] {
		k.addf("duplicate %s name %q", kind, name)
	}
	seen[name] = true
}

func (k *checker) between(what string, v, lo, hi int) {
	if v < lo || v > hi {
		k.addf("%s must be between %d and %d, got %d", what, lo, hi, v)
	}
}

func (k *checker) duration(what string, v Duration, lo, hi time.Duration) {
	if v.D() < lo || v.D() > hi {
		k.addf("%s must be between %s and %s, got %s", what, lo, hi, v.D())
	}
}

func (k *checker) file(what, path string) {
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\x00\n\r") {
		k.addf("%s must be an absolute path", what)
	}
}

// ValidHost reports whether s is a hostname, optionally with a leading "*.".
func ValidHost(s string) bool { return len(s) <= 253 && hostRe.MatchString(s) }

// SplitAddress parses a backend address of the form host:port.
func SplitAddress(s string) (string, int, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("address %q must be host:port", s)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("address %q has an invalid port", s)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
			return "", 0, fmt.Errorf("address %q is not a usable destination", s)
		}
	} else if !ValidHost(host) || strings.HasPrefix(host, "*") {
		return "", 0, fmt.Errorf("address %q has an invalid host", s)
	}
	return host, n, nil
}

// Validate checks the whole document and reports every problem found.
func (c *Config) Validate() error {
	k := &checker{}
	if c.APIVersion != APIVersion {
		k.addf("apiVersion must be %q", APIVersion)
	}
	if len(c.Listeners) > maxListeners || len(c.Routes) > maxRoutes || len(c.Pools) > maxPools {
		return fmt.Errorf("limits exceeded: at most %d listeners, %d routes and %d pools", maxListeners, maxRoutes, maxPools)
	}
	switch c.Adaptive.Mode {
	case AdaptiveOff, AdaptiveShadow, AdaptiveActive:
	default:
		k.addf("adaptive.mode must be off, shadow or active")
	}
	k.duration("adaptive.interval", c.Adaptive.Interval, time.Second, time.Hour)
	c.validatePools(k)
	c.validateListeners(k)
	c.validateRoutes(k)
	return errors.Join(k.errs...)
}

func (c *Config) validatePools(k *checker) {
	seen := map[string]bool{}
	for _, p := range c.Pools {
		k.name("pool", p.Name, seen)
		at := "pool " + p.Name
		switch p.Algorithm {
		case AlgoRoundRobin, AlgoLeastRequest, AlgoRandom, AlgoRingHash, AlgoMaglev:
		default:
			k.addf("%s: unknown algorithm %q", at, p.Algorithm)
		}
		if p.Protocol != "http1" && p.Protocol != "http2" {
			k.addf("%s: protocol must be http1 or http2", at)
		}
		k.duration(at+": connectTimeout", p.ConnectTimeout, 100*time.Millisecond, time.Minute)
		if p.TLS != nil {
			if !ValidHost(p.TLS.ServerName) {
				k.addf("%s: tls.serverName is required to verify backends", at)
			}
			if p.TLS.CAFile != "" {
				k.file(at+": tls.caFile", p.TLS.CAFile)
			}
		}
		if h := p.HealthCheck; h != nil {
			if h.Type != "http" && h.Type != "tcp" {
				k.addf("%s: healthCheck.type must be http or tcp", at)
			}
			if h.Type == "http" && (!strings.HasPrefix(h.Path, "/") || strings.ContainsAny(h.Path, " \r\n\x00") || len(h.Path) > 512) {
				k.addf("%s: healthCheck.path must be an absolute URL path", at)
			}
			k.duration(at+": healthCheck.interval", h.Interval, 500*time.Millisecond, 10*time.Minute)
			k.duration(at+": healthCheck.timeout", h.Timeout, 100*time.Millisecond, time.Minute)
			k.between(at+": healthCheck.unhealthyAfter", h.UnhealthyAfter, 1, 100)
			k.between(at+": healthCheck.healthyAfter", h.HealthyAfter, 1, 100)
		}
		if o := p.Outlier; o != nil {
			k.between(at+": outlier.consecutive5xx", o.Consecutive5xx, 1, 1000)
			k.between(at+": outlier.maxEjectionPercent", o.MaxEjectionPercent, 0, 100)
			k.duration(at+": outlier.baseEjectionTime", o.BaseEjectionTime, time.Second, time.Hour)
		}
		if b := p.Circuit; b != nil {
			k.between(at+": circuit.maxConnections", b.MaxConnections, 1, 1_000_000)
			k.between(at+": circuit.maxPendingRequests", b.MaxPendingRequests, 1, 1_000_000)
			k.between(at+": circuit.maxRequests", b.MaxRequests, 1, 1_000_000)
			k.between(at+": circuit.maxRetries", b.MaxRetries, 1, 100_000)
		}
		if a := p.Autoscale; a != nil {
			k.between(at+": autoscale.targetRequestsPerSecond", a.TargetRPS, 1, 10_000_000)
			k.between(at+": autoscale.min", a.Min, 1, maxBackends)
			k.between(at+": autoscale.max", a.Max, a.Min, maxBackends)
		}
		if len(p.Backends) > maxBackends {
			k.addf("%s: at most %d backends", at, maxBackends)
			continue
		}
		names, addrs := map[string]bool{}, map[string]bool{}
		for _, b := range p.Backends {
			k.name(at+" backend", b.Name, names)
			if _, _, err := SplitAddress(b.Address); err != nil {
				k.addf("%s backend %s: %v", at, b.Name, err)
			}
			if addrs[b.Address] {
				k.addf("%s: duplicate backend address %s", at, b.Address)
			}
			addrs[b.Address] = true
			k.between(at+" backend "+b.Name+": weight", b.Weight, 1, maxWeight)
			if b.Location != nil {
				if err := b.Location.Validate(); err != nil {
					k.addf("%s backend %s: %v", at, b.Name, err)
				}
			}
			if p.Algorithm == AlgoRandom && b.Weight != p.Backends[0].Weight {
				k.addf("%s: the random algorithm ignores weights; use equal weights or another algorithm", at)
			}
		}
	}
}

func (c *Config) validateListeners(k *checker) {
	seen := map[string]bool{}
	ports := map[string]string{}
	for _, l := range c.Listeners {
		k.name("listener", l.Name, seen)
		at := "listener " + l.Name
		if _, err := netip.ParseAddr(l.Address); err != nil {
			k.addf("%s: address must be an IP address", at)
		}
		k.between(at+": port", l.Port, 1, 65535)
		transport := "tcp"
		if l.Protocol == ProtoUDP {
			transport = "udp"
		}
		// A wildcard and a specific address on the same port also collide.
		key := transport + "/" + strconv.Itoa(l.Port)
		if other, ok := ports[key]; ok {
			k.addf("%s: port %d/%s is already used by listener %s", at, l.Port, transport, other)
		}
		ports[key] = l.Name
		if l.HTTP3 {
			if l.Protocol != ProtoHTTPS {
				k.addf("%s: http3 applies only to https listeners", at)
			}
			udp := "udp/" + strconv.Itoa(l.Port)
			if other, ok := ports[udp]; ok {
				k.addf("%s: port %d/udp is already used by listener %s", at, l.Port, other)
			}
			ports[udp] = l.Name
		}
		switch l.Protocol {
		case ProtoHTTP, ProtoHTTPS:
			if l.Pool != "" {
				k.addf("%s: pool applies only to tcp and udp listeners; use routes", at)
			}
		case ProtoTCP, ProtoUDP:
			if c.Pool(l.Pool) == nil {
				k.addf("%s: pool %q does not exist", at, l.Pool)
			}
		default:
			k.addf("%s: protocol must be http, https, tcp or udp", at)
		}
		if l.RedirectToHTTPS && l.Protocol != ProtoHTTP {
			k.addf("%s: redirectToHTTPS applies only to http listeners", at)
		}
		if (l.Protocol == ProtoHTTPS) != (l.TLS != nil) {
			k.addf("%s: tls is required for https listeners and only for them", at)
			continue
		}
		if t := l.TLS; t != nil {
			for _, d := range t.Domains {
				if !ValidHost(d) {
					k.addf("%s: invalid TLS domain %q", at, d)
				}
			}
			switch t.Mode {
			case TLSAuto:
				if len(t.Domains) == 0 {
					k.addf("%s: tls.domains is required in auto mode", at)
				}
				for _, d := range t.Domains {
					if !strings.Contains(strings.TrimPrefix(d, "*."), ".") {
						k.addf("%s: auto TLS needs a fully qualified domain, got %q", at, d)
					}
				}
			case TLSSelfSigned:
				if len(t.Domains) == 0 {
					k.addf("%s: tls.domains is required in selfsigned mode", at)
				}
			case TLSFiles:
				k.file(at+": tls.certFile", t.CertFile)
				k.file(at+": tls.keyFile", t.KeyFile)
			default:
				k.addf("%s: tls.mode must be auto, selfsigned or files", at)
			}
		}
	}
}

func (c *Config) validateRoutes(k *checker) {
	seen := map[string]bool{}
	for _, r := range c.Routes {
		k.name("route", r.Name, seen)
		at := "route " + r.Name
		l := c.Listener(r.Listener)
		switch {
		case l == nil:
			k.addf("%s: listener %q does not exist", at, r.Listener)
		case l.Protocol != ProtoHTTP && l.Protocol != ProtoHTTPS:
			k.addf("%s: listener %q is not HTTP", at, r.Listener)
		case l.RedirectToHTTPS:
			k.addf("%s: listener %q only redirects to https and cannot have routes", at, r.Listener)
		}
		for _, h := range r.Hosts {
			if h != "*" && !ValidHost(h) {
				k.addf("%s: invalid host %q", at, h)
			}
		}
		if !strings.HasPrefix(r.PathPrefix, "/") || strings.ContainsAny(r.PathPrefix, " \r\n\x00?#") {
			k.addf("%s: pathPrefix must be an absolute path", at)
		}
		for name, v := range r.Headers {
			if !headerRe.MatchString(name) || strings.ContainsAny(v, "\r\n\x00") {
				k.addf("%s: invalid header match %q", at, name)
			}
		}
		var targets []string
		switch {
		case (r.Pool == "") == (len(r.Split) == 0):
			k.addf("%s: set exactly one of pool or split", at)
		case r.Pool != "":
			targets = []string{r.Pool}
		default:
			total, used := 0, map[string]bool{}
			for _, s := range r.Split {
				k.between(at+": split weight", s.Weight, 0, maxWeight)
				if used[s.Pool] {
					k.addf("%s: pool %q appears twice in split", at, s.Pool)
				}
				used[s.Pool] = true
				total += s.Weight
				targets = append(targets, s.Pool)
			}
			if total == 0 {
				k.addf("%s: split weights must not all be zero", at)
			}
		}
		for _, t := range targets {
			p := c.Pool(t)
			if p == nil {
				k.addf("%s: pool %q does not exist", at, t)
			} else if r.Sticky != nil && p.Algorithm != AlgoRingHash && p.Algorithm != AlgoMaglev {
				k.addf("%s: sticky sessions require pool %s to use ring_hash or maglev", at, t)
			}
		}
		k.duration(at+": timeout", r.Timeout, time.Millisecond, time.Hour)
		if r.Retries != nil {
			k.between(at+": retries.attempts", r.Retries.Attempts, 0, 10)
			k.duration(at+": retries.perTryTimeout", r.Retries.PerTryTimeout, 0, time.Hour)
		}
		if r.Sticky != nil {
			if !tokenRe.MatchString(r.Sticky.Cookie) {
				k.addf("%s: invalid sticky cookie name", at)
			}
			k.duration(at+": sticky.ttl", r.Sticky.TTL, time.Second, 30*24*time.Hour)
		}
		if r.Limit != nil {
			k.between(at+": rateLimit.requestsPerSecond", r.Limit.RequestsPerSecond, 1, 10_000_000)
			k.between(at+": rateLimit.burst", r.Limit.Burst, 1, 10_000_000)
		}
		if r.Access != nil {
			for _, cidr := range append(append([]string{}, r.Access.Allow...), r.Access.Deny...) {
				if _, err := netip.ParsePrefix(cidr); err != nil {
					k.addf("%s: access entry %q must be CIDR notation", at, cidr)
				}
			}
		}
	}
}

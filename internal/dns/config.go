// Package dns is an authoritative name server for global load balancing: it
// answers with the healthy entry points closest to the client.
package dns

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
)

// Config describes one DNS zone.
type Config struct {
	Zone        string   `yaml:"zone"`
	Listen      string   `yaml:"listen"`
	NameServers []string `yaml:"nameServers"`
	// TTL bounds how long resolvers keep sending clients to a failed address.
	TTL     model.Duration `yaml:"ttl"`
	Regions []Region       `yaml:"regions"`
	Records []Record       `yaml:"records"`
	// QueriesPerSecond limits answers per client network over UDP.
	QueriesPerSecond int `yaml:"queriesPerSecond"`
	// GeoIP is the path of a MaxMind format database, optional.
	GeoIP string `yaml:"geoip"`
}

// Region maps client networks to a region name.
type Region struct {
	Name     string   `yaml:"name"`
	Networks []string `yaml:"networks"`
	// Countries and Continents use ISO codes and need a geoip database.
	Countries  []string `yaml:"countries"`
	Continents []string `yaml:"continents"`
	// Fallback lists regions to prefer, in order, when this one is down.
	Fallback []string `yaml:"fallback"`
}

// Record is a balanced name.
type Record struct {
	Name      string     `yaml:"name"` // relative to the zone; "@" is the apex
	Answers   int        `yaml:"answers"`
	Check     *Check     `yaml:"check"`
	Endpoints []Endpoint `yaml:"endpoints"`
}

// Check probes the endpoints of a record.
type Check struct {
	URL            string         `yaml:"url"` // "{address}" is replaced
	Host           string         `yaml:"host"`
	Interval       model.Duration `yaml:"interval"`
	Timeout        model.Duration `yaml:"timeout"`
	UnhealthyAfter int            `yaml:"unhealthyAfter"`
	HealthyAfter   int            `yaml:"healthyAfter"`
}

// Endpoint is a public address of a load balancer.
type Endpoint struct {
	Address string `yaml:"address"`
	Region  string `yaml:"region"`
	Weight  int    `yaml:"weight"`
}

// Parse reads and validates a zone configuration.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil && err != io.EOF {
		return nil, err
	}
	return &c, c.prepare()
}

func fqdn(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) + "." }

func (c *Config) prepare() error {
	var errs []error
	addf := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if !model.ValidHost(strings.TrimSuffix(c.Zone, ".")) {
		addf("zone is required")
	}
	c.Zone = fqdn(c.Zone)
	if c.Listen == "" {
		c.Listen = "0.0.0.0:53"
	}
	if c.TTL == 0 {
		c.TTL = model.Duration(30 * time.Second)
	}
	if c.TTL.D() < time.Second || c.TTL.D() > 24*time.Hour {
		addf("ttl must be between 1s and 24h")
	}
	if c.QueriesPerSecond == 0 {
		c.QueriesPerSecond = 100
	}
	if len(c.NameServers) == 0 {
		addf("nameServers is required")
	}
	for i, n := range c.NameServers {
		if !model.ValidHost(strings.TrimSuffix(n, ".")) {
			addf("invalid name server %q", n)
		}
		c.NameServers[i] = fqdn(n)
	}
	regions := map[string]bool{}
	for _, r := range c.Regions {
		regions[r.Name] = true
		for _, code := range append(append([]string{}, r.Countries...), r.Continents...) {
			if len(code) != 2 {
				addf("region %s: %q is not a two letter code", r.Name, code)
			}
		}
		for _, n := range r.Networks {
			if _, err := netip.ParsePrefix(n); err != nil {
				addf("region %s: %q is not CIDR notation", r.Name, n)
			}
		}
	}
	names := map[string]bool{}
	for i := range c.Records {
		r := &c.Records[i]
		full := c.Zone
		if r.Name != "@" {
			if !model.ValidHost(r.Name) {
				addf("invalid record name %q", r.Name)
			}
			full = strings.ToLower(r.Name) + "." + c.Zone
		}
		r.Name = full
		if names[full] || len(full) > 254 {
			addf("duplicate or too long record %q", full)
		}
		names[full] = true
		if r.Answers == 0 {
			r.Answers = 2
		}
		if r.Answers < 1 || r.Answers > 8 {
			addf("%s: answers must be between 1 and 8", full)
		}
		if len(r.Endpoints) == 0 || len(r.Endpoints) > 256 {
			addf("%s: between 1 and 256 endpoints are required", full)
		}
		for j := range r.Endpoints {
			e := &r.Endpoints[j]
			if _, err := netip.ParseAddr(e.Address); err != nil {
				addf("%s: endpoint %q is not an IP address", full, e.Address)
			}
			if e.Weight == 0 {
				e.Weight = 100
			}
			if e.Weight < 1 || e.Weight > 1000 {
				addf("%s: weight must be between 1 and 1000", full)
			}
			if e.Region != "" && !regions[e.Region] {
				addf("%s: unknown region %q", full, e.Region)
			}
		}
		if k := r.Check; k != nil {
			if !strings.HasPrefix(k.URL, "http://") && !strings.HasPrefix(k.URL, "https://") || !strings.Contains(k.URL, "{address}") {
				addf("%s: check.url must be http(s) and contain {address}", full)
			}
			if k.Interval == 0 {
				k.Interval = model.Duration(5 * time.Second)
			}
			if k.Timeout == 0 {
				k.Timeout = model.Duration(2 * time.Second)
			}
			if k.Interval.D() < 500*time.Millisecond || k.Timeout.D() < 100*time.Millisecond {
				addf("%s: check interval or timeout is too small", full)
			}
			if k.UnhealthyAfter <= 0 {
				k.UnhealthyAfter = 3
			}
			if k.HealthyAfter <= 0 {
				k.HealthyAfter = 2
			}
		}
	}
	return errors.Join(errs...)
}

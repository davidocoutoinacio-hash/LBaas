// Package api holds the wire types shared by the agent, the control plane and
// the command line.
package api

import (
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/adaptive"
	"github.com/davidocoutoinacio-hash/LBaas/internal/geo"
	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
)

// ConfigDocument is a configuration with its revision.
type ConfigDocument struct {
	Revision string        `json:"revision"`
	Managed  bool          `json:"managed,omitempty"`
	Config   *model.Config `json:"config"`
}

// BackendStatus is the live state of one backend.
type BackendStatus struct {
	Name     string  `json:"name"`
	Address  string  `json:"address"`
	Healthy  bool    `json:"healthy"`
	Draining bool    `json:"draining,omitempty"`
	Weight   int     `json:"weight"` // weight in effect
	Active   uint64  `json:"activeRequests"`
	Requests uint64  `json:"requests"`
	Errors   uint64  `json:"errors"`
	Latency  float64 `json:"latencyMs,omitempty"`
	Score    float64 `json:"score,omitempty"`
	// SuggestedWeight is reported in shadow mode.
	SuggestedWeight int           `json:"suggestedWeight,omitempty"`
	Location        *geo.Location `json:"location,omitempty"`
}

// PoolStatus is the live state of one pool.
type PoolStatus struct {
	Name     string           `json:"name"`
	Backends []BackendStatus  `json:"backends"`
	Signal   *adaptive.Signal `json:"signal,omitempty"`
}

// NodeStatus describes a node.
type NodeStatus struct {
	Version        string       `json:"version"`
	Revision       string       `json:"revision"`
	ProxyConnected bool         `json:"proxyConnected"`
	ProxyReady     bool         `json:"proxyReady"`
	Managed        bool         `json:"managed"`
	LastError      string       `json:"lastError,omitempty"`
	Pools          []PoolStatus `json:"pools"`
	Requests       uint64       `json:"requests"` // served since the proxy started
	UpdatedAt      time.Time    `json:"updatedAt"`

	Location     geo.Location  `json:"location"`
	Traffic      Traffic       `json:"traffic"`
	Certificates []Certificate `json:"certificates,omitempty"`
}

// LatencyBounds are the upper limits, in milliseconds, of the latency
// histogram. A last slot counts every request.
var LatencyBounds = []float64{1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}

// Traffic holds client side counters, cumulative since the proxy started.
type Traffic struct {
	Status2xx   uint64   `json:"status2xx"`
	Status3xx   uint64   `json:"status3xx"`
	Status4xx   uint64   `json:"status4xx"`
	Status5xx   uint64   `json:"status5xx"`
	BytesIn     uint64   `json:"bytesIn"`
	BytesOut    uint64   `json:"bytesOut"`
	RateLimited uint64   `json:"rateLimited"`
	Connections uint64   `json:"connections"`       // open now
	Latency     []uint64 `json:"latency,omitempty"` // cumulative histogram
}

// Certificate describes a certificate served by a node.
type Certificate struct {
	Listener string    `json:"listener"`
	Domains  []string  `json:"domains"`
	NotAfter time.Time `json:"notAfter"`
}

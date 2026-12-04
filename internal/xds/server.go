package xds

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	cache "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	server "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"google.golang.org/grpc"
)

// NodeID identifies the single proxy served by a node-local server.
const NodeID = "octohorse-node"

type nodeHash struct{}

func (nodeHash) ID(*core.Node) string { return NodeID }

var watched = []string{resource.ClusterType, resource.EndpointType, resource.ListenerType, resource.RouteType, resource.SecretType}

// ErrRejected is returned when the proxy refuses a configuration.
var ErrRejected = errors.New("proxy rejected the configuration")

// Server is an ADS server that reports whether the proxy accepted each snapshot.
type Server struct {
	cache cache.SnapshotCache
	grpc  *grpc.Server

	mu      sync.Mutex
	changed chan struct{}
	streams int
	acked   map[string]string // type -> last accepted version
	sent    map[string]string // nonce key -> version
	nacks   map[string]nack   // type -> last rejection
}

type nack struct{ version, reason string }

// NewServer creates an unstarted server.
func NewServer() *Server {
	return &Server{
		cache:   cache.NewSnapshotCache(true, nodeHash{}, nil),
		changed: make(chan struct{}),
		acked:   map[string]string{},
		sent:    map[string]string{},
		nacks:   map[string]nack{},
	}
}

// Serve listens on a Unix socket, readable only by the owner, until ctx ends.
func (s *Server) Serve(ctx context.Context, socket string) error {
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lis, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", socket, err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		lis.Close()
		return err
	}
	callbacks := server.CallbackFuncs{
		StreamOpenFunc: func(context.Context, int64, string) error {
			s.update(func() { s.streams++ })
			return nil
		},
		StreamClosedFunc: func(context.Context, int64, *core.Node) {
			s.update(func() {
				s.streams--
				if s.streams == 0 {
					clear(s.acked)
					clear(s.sent)
				}
			})
		},
		StreamRequestFunc: func(_ context.Context, stream int64, req *discovery.DiscoveryRequest) error {
			s.update(func() { s.observe(stream, req) })
			return nil
		},
		StreamResponseFunc: func(_ context.Context, stream int64, _ *discovery.DiscoveryRequest, res *discovery.DiscoveryResponse) {
			s.update(func() { s.sent[key(stream, res.GetTypeUrl(), res.GetNonce())] = res.GetVersionInfo() })
		},
	}
	xdsServer := server.NewServer(ctx, s.cache, callbacks)
	s.grpc = grpc.NewServer(grpc.MaxConcurrentStreams(16))
	discovery.RegisterAggregatedDiscoveryServiceServer(s.grpc, xdsServer)
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			s.grpc.Stop()
		case <-done:
		}
	}()
	defer close(done)
	if err := s.grpc.Serve(lis); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

func key(stream int64, typ, nonce string) string { return fmt.Sprintf("%d|%s|%s", stream, typ, nonce) }

func (s *Server) update(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *Server) observe(stream int64, req *discovery.DiscoveryRequest) {
	typ, nonce := req.GetTypeUrl(), req.GetResponseNonce()
	if nonce == "" {
		return
	}
	k := key(stream, typ, nonce)
	version, ok := s.sent[k]
	if !ok {
		return
	}
	if detail := req.GetErrorDetail(); detail != nil {
		s.nacks[typ] = nack{version: version, reason: detail.GetMessage()}
	} else {
		s.acked[typ] = version
		delete(s.nacks, typ)
	}
	delete(s.sent, k)
}

// Connected reports whether a proxy is currently attached.
func (s *Server) Connected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams > 0
}

// Publish makes a snapshot current.
func (s *Server) Publish(ctx context.Context, snap *cache.Snapshot) error {
	s.update(func() { clear(s.nacks) })
	return s.cache.SetSnapshot(ctx, NodeID, snap)
}

// Wait blocks until the proxy accepts every resource of snap, rejects one, or
// ctx ends.
func (s *Server) Wait(ctx context.Context, snap *cache.Snapshot) error {
	for {
		s.mu.Lock()
		pending := ""
		for _, typ := range watched {
			version := snap.GetVersion(typ)
			if n, ok := s.nacks[typ]; ok && n.version == version {
				s.mu.Unlock()
				return fmt.Errorf("%w: %s", ErrRejected, n.reason)
			}
			// Types without resources may never be requested, except the two
			// roots that the proxy always subscribes to.
			root := typ == resource.ClusterType || typ == resource.ListenerType
			if (root || len(snap.GetResources(typ)) > 0) && s.acked[typ] != version {
				pending = typ
			}
		}
		changed, connected := s.changed, s.streams > 0
		s.mu.Unlock()
		if pending == "" && connected {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("proxy did not confirm %s: %w", pending, ctx.Err())
		}
	}
}

package agent

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/davidocoutoinacio-hash/LBaas/internal/model"
)

const (
	resolveEvery   = 5 * time.Second
	resolveTimeout = 2 * time.Second
	maxAddresses   = 100
)

// resolver turns backend host names into addresses. Doing this in the agent,
// instead of in the proxy, keeps weight changes cheap and lets unsafe answers
// be discarded.
type resolver struct {
	lookup func(context.Context, string) ([]netip.Addr, error)

	mu    sync.Mutex
	cache map[string][]netip.Addr
}

func newResolver() *resolver {
	return &resolver{cache: map[string][]netip.Addr{}, lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}}
}

// usable drops answers that must never receive traffic, such as the link-local
// metadata service of cloud providers, and prefers IPv4.
func usable(in []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, a := range in {
		a = a.Unmap()
		switch {
		case a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a == netip.MustParseAddr("fd00:ec2::254"):
		case a.Is4():
			v4 = append(v4, a)
		default:
			v6 = append(v6, a.WithZone(""))
		}
	}
	if len(v4) == 0 {
		v4 = v6
	}
	slices.SortFunc(v4, netip.Addr.Compare)
	v4 = slices.Compact(v4)
	return v4[:min(len(v4), maxAddresses)]
}

func hostNames(c *model.Config) []string {
	var out []string
	for _, p := range c.Pools {
		for _, b := range p.Backends {
			if host, _, err := model.SplitAddress(b.Address); err == nil {
				if _, err := netip.ParseAddr(host); err != nil {
					out = append(out, host)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// update resolves names concurrently and reports whether any answer changed. A
// failed lookup keeps the last known addresses.
func (r *resolver) update(ctx context.Context, names []string) bool {
	var (
		wg      sync.WaitGroup
		changed bool
		slots   = make(chan struct{}, 32)
	)
	for _, name := range names {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
			defer cancel()
			found, err := r.lookup(ctx, name)
			if err != nil {
				return
			}
			next := usable(found)
			r.mu.Lock()
			defer r.mu.Unlock()
			if !slices.Equal(r.cache[name], next) {
				r.cache[name], changed = next, true
			}
		}()
	}
	wg.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	return changed
}

// addresses returns the answers for the names of c, resolving unknown ones.
func (r *resolver) addresses(ctx context.Context, c *model.Config) map[string][]netip.Addr {
	names := hostNames(c)
	r.mu.Lock()
	var unknown []string
	for _, n := range names {
		if _, ok := r.cache[n]; !ok {
			unknown = append(unknown, n)
		}
	}
	r.mu.Unlock()
	r.update(ctx, unknown)
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string][]netip.Addr{}
	for _, n := range names {
		out[n] = r.cache[n]
	}
	return out
}

// interval retries quickly while some name has no address at all.
func (r *resolver) interval(names []string) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range names {
		if len(r.cache[n]) == 0 {
			return time.Second
		}
	}
	return resolveEvery
}

// watch re-resolves names and republishes the configuration when they move.
func (a *Agent) watch(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.resolver.interval(hostNames(a.Config().Config))):
		}
		if a.resolver.update(ctx, hostNames(a.Config().Config)) || a.stale() {
			err := a.refresh(ctx, nil, "")
			a.mu.Lock()
			a.pending = err != nil
			a.mu.Unlock()
			if err != nil {
				a.log.Warn("publishing new backend addresses failed", "error", err)
			}
		}
	}
}

func (a *Agent) stale() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.pending
}

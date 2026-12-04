package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxUDP         = 1232
	optionSubnet   = 8
	maxTCPSessions = 256
)

type target struct {
	Endpoint
	addr    netip.Addr
	healthy atomic.Bool
}

type record struct {
	Record
	targets []*target
}

type network struct {
	prefix netip.Prefix
	region *Region
}

// Server answers queries for one zone.
type Server struct {
	cfg      *Config
	log      *slog.Logger
	records  map[string]*record
	networks []network // most specific first
	serial   uint32
	// Locate resolves client addresses that no listed network contains.
	Locate Locator

	mu     sync.Mutex
	second int64
	counts map[netip.Prefix]int
}

// New creates a server from a parsed configuration.
func New(c *Config, log *slog.Logger) *Server {
	s := &Server{cfg: c, log: log, records: map[string]*record{}, serial: uint32(time.Now().Unix()), counts: map[netip.Prefix]int{}}
	for _, r := range c.Records {
		rec := &record{Record: r}
		for _, e := range r.Endpoints {
			t := &target{Endpoint: e, addr: netip.MustParseAddr(e.Address)} // validated
			t.healthy.Store(true)
			rec.targets = append(rec.targets, t)
		}
		s.records[r.Name] = rec
	}
	for i := range c.Regions {
		for _, n := range c.Regions[i].Networks {
			s.networks = append(s.networks, network{netip.MustParsePrefix(n).Masked(), &c.Regions[i]})
		}
	}
	slices.SortStableFunc(s.networks, func(a, b network) int { return b.prefix.Bits() - a.prefix.Bits() })
	return s
}

func (s *Server) region(a netip.Addr) *Region {
	for _, n := range s.networks {
		if n.prefix.Contains(a.Unmap()) {
			return n.region
		}
	}
	return s.byGeography(a.Unmap())
}

// candidates returns the endpoints to answer with: healthy ones of the client
// region, then of its fallbacks, then any healthy one. When everything looks
// down all are returned, because an empty answer cannot recover by itself.
func (r *record) candidates(region *Region, family func(netip.Addr) bool) []*target {
	var all, healthy []*target
	for _, t := range r.targets {
		if !family(t.addr) {
			continue
		}
		all = append(all, t)
		if t.healthy.Load() {
			healthy = append(healthy, t)
		}
	}
	if len(healthy) == 0 {
		return all
	}
	if region != nil {
		for _, name := range append([]string{region.Name}, region.Fallback...) {
			var in []*target
			for _, t := range healthy {
				if t.Region == name {
					in = append(in, t)
				}
			}
			if len(in) > 0 {
				return in
			}
		}
	}
	return healthy
}

// pick draws up to n targets without repetition, proportionally to weight.
func pick(from []*target, n int) []*target {
	pool := slices.Clone(from)
	var out []*target
	for len(pool) > 0 && len(out) < n {
		total := 0
		for _, t := range pool {
			total += t.Weight
		}
		x := rand.IntN(total)
		for i, t := range pool {
			if x -= t.Weight; x < 0 {
				out = append(out, t)
				pool = slices.Delete(pool, i, i+1)
				break
			}
		}
	}
	return out
}

// clientSubnet reads the EDNS Client Subnet option (RFC 7871).
func clientSubnet(data []byte) (netip.Addr, bool) {
	if len(data) < 4 {
		return netip.Addr{}, false
	}
	family, bits := binary.BigEndian.Uint16(data), int(data[2])
	size := map[uint16]int{1: 4, 2: 16}[family]
	if size == 0 || bits == 0 || bits > size*8 || len(data)-4 != (bits+7)/8 {
		return netip.Addr{}, false
	}
	buf := make([]byte, size)
	copy(buf, data[4:])
	a, ok := netip.AddrFromSlice(buf)
	return a, ok
}

// Handle builds the response to one query. It returns nil for packets that
// deserve no answer.
func (s *Server) Handle(query []byte, from netip.Addr, udp bool) []byte {
	var p dnsmessage.Parser
	head, err := p.Start(query)
	if err != nil || head.Response {
		return nil
	}
	reply := dnsmessage.Header{ID: head.ID, Response: true, OpCode: head.OpCode, RecursionDesired: head.RecursionDesired}
	questions, err := p.AllQuestions()
	if err != nil || len(questions) != 1 {
		reply.RCode = dnsmessage.RCodeFormatError
		return pack(reply, nil, nil, nil, false)
	}
	q := questions[0]
	limit, edns := 512, false
	if p.SkipAllAnswers() == nil && p.SkipAllAuthorities() == nil {
		for {
			h, err := p.AdditionalHeader()
			if err != nil {
				break
			}
			if h.Type != dnsmessage.TypeOPT {
				if p.SkipAdditional() != nil {
					break
				}
				continue
			}
			edns = true
			limit = min(max(int(h.Class), 512), maxUDP)
			opt, err := p.OPTResource()
			if err != nil {
				break
			}
			for _, o := range opt.Options {
				if o.Code == optionSubnet {
					if a, ok := clientSubnet(o.Data); ok {
						from = a
					}
				}
			}
		}
	}

	name := strings.ToLower(q.Name.String())
	inZone := name == s.cfg.Zone || strings.HasSuffix(name, "."+s.cfg.Zone)
	switch {
	case head.OpCode != 0:
		reply.RCode = dnsmessage.RCodeNotImplemented
		return pack(reply, &q, nil, nil, edns)
	case !inZone || q.Class != dnsmessage.ClassINET:
		reply.RCode = dnsmessage.RCodeRefused
		return pack(reply, &q, nil, nil, edns)
	}
	reply.Authoritative = true
	ttl := uint32(s.cfg.TTL.D().Seconds())
	zone := dnsmessage.MustNewName(s.cfg.Zone)
	rr := func(n dnsmessage.Name, t dnsmessage.Type, body dnsmessage.ResourceBody) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: n, Type: t, Class: dnsmessage.ClassINET, TTL: ttl}, Body: body}
	}
	soa := rr(zone, dnsmessage.TypeSOA, &dnsmessage.SOAResource{
		NS: dnsmessage.MustNewName(s.cfg.NameServers[0]), MBox: dnsmessage.MustNewName("hostmaster." + s.cfg.Zone),
		Serial: s.serial, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: ttl,
	})

	var answers []dnsmessage.Resource
	rec := s.records[name]
	switch {
	case name == s.cfg.Zone && q.Type == dnsmessage.TypeSOA:
		answers = append(answers, soa)
	case name == s.cfg.Zone && q.Type == dnsmessage.TypeNS:
		for _, n := range s.cfg.NameServers {
			answers = append(answers, rr(q.Name, dnsmessage.TypeNS, &dnsmessage.NSResource{NS: dnsmessage.MustNewName(n)}))
		}
	case rec != nil && (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA):
		v4 := q.Type == dnsmessage.TypeA
		for _, t := range pick(rec.candidates(s.region(from), func(a netip.Addr) bool { return a.Is4() == v4 }), rec.Answers) {
			if v4 {
				answers = append(answers, rr(q.Name, q.Type, &dnsmessage.AResource{A: t.addr.As4()}))
			} else {
				answers = append(answers, rr(q.Name, q.Type, &dnsmessage.AAAAResource{AAAA: t.addr.As16()}))
			}
		}
	case rec == nil && name != s.cfg.Zone:
		reply.RCode = dnsmessage.RCodeNameError
	}
	var authority []dnsmessage.Resource
	if len(answers) == 0 {
		authority = []dnsmessage.Resource{soa}
	}
	out := pack(reply, &q, answers, authority, edns)
	if udp && len(out) > limit {
		reply.Truncated = true
		out = pack(reply, &q, nil, nil, edns)
	}
	return out
}

func pack(h dnsmessage.Header, q *dnsmessage.Question, answers, authority []dnsmessage.Resource, edns bool) []byte {
	m := dnsmessage.Message{Header: h, Answers: answers, Authorities: authority}
	if q != nil {
		m.Questions = []dnsmessage.Question{*q}
	}
	if edns {
		var rh dnsmessage.ResourceHeader
		if rh.SetEDNS0(maxUDP, h.RCode, false) == nil {
			m.Additionals = []dnsmessage.Resource{{Header: rh, Body: &dnsmessage.OPTResource{}}}
		}
	}
	out, err := m.Pack()
	if err != nil {
		return nil
	}
	return out
}

// allow limits UDP answers per client network, so that spoofed queries cannot
// use this server to flood a victim.
func (s *Server) allow(a netip.Addr) bool {
	bits := 24
	if a.Unmap().Is6() {
		bits = 56
	}
	prefix, err := a.Unmap().Prefix(bits)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := time.Now().Unix(); now != s.second {
		s.second = now
		clear(s.counts)
	}
	if len(s.counts) >= 100_000 && s.counts[prefix] == 0 {
		return false
	}
	s.counts[prefix]++
	return s.counts[prefix] <= s.cfg.QueriesPerSecond
}

func (s *Server) serveUDP(conn *net.UDPConn) error {
	buf := make([]byte, 4096)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		if !s.allow(from.Addr()) {
			continue
		}
		if out := s.Handle(buf[:n], from.Addr(), true); out != nil {
			_, _ = conn.WriteToUDPAddrPort(out, from)
		}
	}
}

func (s *Server) serveTCP(l net.Listener) error {
	slots := make(chan struct{}, maxTCPSessions)
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { conn.Close(); <-slots }()
			remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			for range 16 {
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				out := s.Handle(query, remote.Addr(), false)
				if out == nil {
					return
				}
				binary.BigEndian.PutUint16(size[:], uint16(len(out)))
				if _, err := conn.Write(append(size[:], out...)); err != nil {
					return
				}
			}
		}()
	}
}

func (s *Server) monitor(ctx context.Context, k *Check, t *target) {
	client := &http.Client{
		Timeout:       k.Timeout.D(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: k.Host, MinVersion: tls.VersionTLS12}},
	}
	address := t.Address
	if t.addr.Is6() {
		address = "[" + address + "]"
	}
	url := strings.ReplaceAll(k.URL, "{address}", address)
	good, bad := 0, 0
	for {
		ok := false
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil); err == nil {
			req.Host = k.Host
			if res, err := client.Do(req); err == nil {
				res.Body.Close()
				ok = res.StatusCode < 400
			}
		}
		if ctx.Err() != nil {
			return
		}
		if ok {
			good, bad = good+1, 0
		} else {
			good, bad = 0, bad+1
		}
		if healthy := t.healthy.Load(); (healthy && bad >= k.UnhealthyAfter) || (!healthy && good >= k.HealthyAfter) {
			t.healthy.Store(!healthy)
			s.log.Warn("endpoint changed state", "address", t.Address, "healthy", !healthy)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(k.Interval.D()):
		}
	}
}

// Run serves UDP and TCP until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	if s.cfg.GeoIP != "" && s.Locate == nil {
		locate, closeDB, err := openGeoIP(s.cfg.GeoIP)
		if err != nil {
			return err
		}
		s.Locate = locate
		defer func() { _ = closeDB() }()
	}
	addr, err := net.ResolveUDPAddr("udp", s.cfg.Listen)
	if err != nil {
		return err
	}
	udp, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	defer tcp.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, r := range s.records {
		if r.Check == nil {
			continue
		}
		for _, t := range r.targets {
			go s.monitor(ctx, r.Check, t)
		}
	}
	errs := make(chan error, 2)
	go func() { errs <- s.serveUDP(udp) }()
	go func() { errs <- s.serveTCP(tcp) }()
	s.log.Info("dns started", "zone", s.cfg.Zone, "listen", s.cfg.Listen)
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	}
}

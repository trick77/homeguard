// Package dnsproxy is the DNS side: it answers blocked names itself and forwards the rest.
package dnsproxy

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/filter"
)

const (
	// queryTimeout covers every attempt of one query.
	queryTimeout = 5 * time.Second
	// blockedTTL is short: an allowed domain works again at once, not after the clients' caches expire.
	blockedTTL = 10
)

// Matcher decides about a normalized name.
type Matcher interface {
	Match(name string) filter.Verdict
}

// Local sends the home network's own names to the resolver that knows them, usually the router.
type Local struct {
	Domains  []string // normalized; private reverse zones always belong to them
	Upstream Upstream // nil: private reverse lookups are answered with NXDOMAIN
}

// Options configures a Server.
type Options struct {
	Upstreams []Upstream
	Local     Local
	Clients   []netip.Prefix
	CacheSize int
	Matcher   Matcher
	Log       *slog.Logger
}

// Stats counts queries since the start.
type Stats struct {
	Queries, Blocked, Cached, Failed uint64
}

// Server answers DNS queries.
type Server struct {
	opt   Options
	up    *pool
	local *pool
	cache *cache

	queries, blocked, cached, failed atomic.Uint64
}

// New returns a Server; Run serves it.
func New(o Options) *Server {
	s := &Server{opt: o, up: &pool{ups: o.Upstreams, log: o.Log}, cache: newCache(o.CacheSize)}
	if o.Local.Upstream != nil {
		s.local = &pool{ups: []Upstream{o.Local.Upstream}, log: o.Log}
	}
	return s
}

// Stats returns the counters.
func (s *Server) Stats() Stats {
	return Stats{
		Queries: s.queries.Load(), Blocked: s.blocked.Load(), Cached: s.cached.Load(), Failed: s.failed.Load(),
	}
}

// Run serves pc and l until ctx ends (nil) or one of them fails.
func (s *Server) Run(ctx context.Context, pc net.PacketConn, l net.Listener) error {
	servers := []*dns.Server{
		{PacketConn: pc, Handler: s, UDPSize: dns.DefaultMsgSize},
		{Listener: l, Handler: s},
	}
	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func() { errc <- srv.ActivateAndServe() }()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	// Closing the sockets works in every state; dns.Server's own Shutdown refuses one that has not started yet.
	_ = pc.Close()
	_ = l.Close()
	return err
}

// ServeDNS implements dns.Handler.
func (s *Server) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if !s.served(w.RemoteAddr()) {
		// An open resolver is an amplifier for attacks on others.
		_ = w.WriteMsg(new(dns.Msg).SetRcode(req, dns.RcodeRefused))
		return
	}
	s.queries.Add(1)
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	resp := finish(req, s.resolve(ctx, req, s.opt.Matcher))
	size := dns.MaxMsgSize
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size = dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil {
			size = max(size, min(int(opt.UDPSize()), ednsSize))
		}
	}
	resp.Truncate(size)
	if err := w.WriteMsg(resp); err != nil {
		s.opt.Log.Debug("dns answer not sent", logging.Err(err))
	}
}

// Resolver looks names up as the server does, but blocks none: a blocklist that blocks its own host would never get
// its correction. In memory, so it needs neither the listener nor the host's resolver, which often is this server.
func (s *Server) Resolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			client, server := net.Pipe()
			go s.answerUnfiltered(ctx, &dns.Conn{Conn: server})
			return client, nil
		},
	}
}

// answerUnfiltered serves c, DNS over a stream, until the other end closes it.
func (s *Server) answerUnfiltered(ctx context.Context, c *dns.Conn) {
	defer func() { _ = c.Close() }()
	for {
		req, err := c.ReadMsg()
		if err != nil {
			return
		}
		qctx, cancel := context.WithTimeout(ctx, queryTimeout)
		resp := finish(req, s.resolve(qctx, req, blockNothing{}))
		cancel()
		if err := c.WriteMsg(resp); err != nil {
			return
		}
	}
}

type blockNothing struct{}

func (blockNothing) Match(string) filter.Verdict { return filter.Verdict{Allowed: true} }

func (s *Server) served(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range s.opt.Clients {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) resolve(ctx context.Context, req *dns.Msg, by Matcher) *dns.Msg {
	if req.Opcode != dns.OpcodeQuery {
		return status(req, dns.RcodeNotImplemented)
	}
	if len(req.Question) != 1 {
		return status(req, dns.RcodeFormatError)
	}
	q := req.Question[0]
	switch q.Qtype {
	case dns.TypeANY, dns.TypeAXFR, dns.TypeIXFR:
		return status(req, dns.RcodeNotImplemented)
	}
	if q.Qclass != dns.ClassINET {
		return status(req, dns.RcodeNotImplemented)
	}
	name := filter.Normalize(q.Name)
	if below(name, "use-application-dns.net") {
		// A browser asks for it before it moves to its own encrypted DNS, past this server; NXDOMAIN keeps it here.
		return status(req, dns.RcodeNameError)
	}
	if below(name, "resolver.arpa") {
		// Discovery of encrypted resolvers: the upstream's answer would send clients there directly (RFC 9462).
		return status(req, dns.RcodeSuccess)
	}
	if privateReverse(name) || s.isLocal(name) {
		if s.local == nil {
			return status(req, dns.RcodeNameError)
		}
		return s.forward(ctx, s.local, req, name)
	}
	v := by.Match(name)
	if v.Blocked {
		return s.block(req)
	}
	resp := s.forward(ctx, s.up, req, name)
	if !v.Allowed && s.blockedAlias(resp) {
		return s.block(req)
	}
	return resp
}

// blockedAlias reports a CNAME to a blocked name: trackers hide behind a subdomain of the site itself.
func (s *Server) blockedAlias(m *dns.Msg) bool {
	for _, rr := range m.Answer {
		if c, ok := rr.(*dns.CNAME); ok && s.opt.Matcher.Match(filter.Normalize(c.Target)).Blocked {
			return true
		}
	}
	return false
}

func (s *Server) forward(ctx context.Context, to *pool, req *dns.Msg, name string) *dns.Msg {
	k := key{name: name, qtype: req.Question[0].Qtype, cd: req.CheckingDisabled, ad: req.AuthenticatedData}
	if opt := req.IsEdns0(); opt != nil {
		k.do = opt.Do()
	}
	if m := s.cache.get(k); m != nil {
		s.cached.Add(1)
		return m
	}
	// A message of our own: a client's EDNS options (its subnet, its cookie) stay in the house.
	q := new(dns.Msg).SetQuestion(dns.Fqdn(name), k.qtype)
	q.CheckingDisabled, q.AuthenticatedData = k.cd, k.ad
	q.SetEdns0(ednsSize, k.do)
	m, err := to.Exchange(ctx, q)
	if err != nil {
		s.failed.Add(1)
		s.opt.Log.Warn("no upstream answered", logging.Err(err))
		return status(req, dns.RcodeServerFailure)
	}
	s.cache.put(k, m)
	return m
}

// block answers with the unspecified address, which clients give up on at once; other types exist without data.
func (s *Server) block(req *dns.Msg) *dns.Msg {
	s.blocked.Add(1)
	m := status(req, dns.RcodeSuccess)
	q := req.Question[0]
	h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: blockedTTL}
	switch q.Qtype {
	case dns.TypeA:
		m.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4zero}}
	case dns.TypeAAAA:
		m.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.IPv6zero}}
	}
	return m
}

func (s *Server) isLocal(name string) bool {
	for _, d := range s.opt.Local.Domains {
		if below(name, d) {
			return true
		}
	}
	return false
}

func status(req *dns.Msg, rcode int) *dns.Msg { return new(dns.Msg).SetRcode(req, rcode) }

// finish makes m the answer to req: the upstream's header and EDNS record are about our query, not the client's.
func finish(req, m *dns.Msg) *dns.Msg {
	m.Id, m.Question = req.Id, req.Question
	m.Response, m.Authoritative = true, false
	m.RecursionDesired, m.RecursionAvailable = req.RecursionDesired, true
	extra := m.Extra[:0]
	for _, rr := range m.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	m.Extra = extra
	if m.Rcode > 0xF { // extended codes live in the EDNS record just removed
		m.Rcode = dns.RcodeServerFailure
	}
	if opt := req.IsEdns0(); opt != nil {
		m.SetEdns0(ednsSize, opt.Do())
	}
	return m
}

// below reports whether name is domain or under it.
func below(name, domain string) bool {
	rest, ok := strings.CutSuffix(name, domain)
	return ok && (rest == "" || strings.HasSuffix(rest, "."))
}

// privateReverse reports a reverse lookup of a private address: public servers cannot know it, and asking them tells
// them about the network (RFC 6303).
func privateReverse(name string) bool {
	for _, z := range privateZones {
		if below(name, z) {
			return true
		}
	}
	return false
}

var privateZones = func() []string {
	z := []string{
		"10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa",
		"c.f.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
	}
	for _, n := range strings.Fields("16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31") {
		z = append(z, n+".172.in-addr.arpa")
	}
	return z
}()

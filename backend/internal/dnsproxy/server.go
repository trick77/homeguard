// Package dnsproxy is the DNS side: it answers blocked names itself and forwards the rest.
package dnsproxy

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/owndns"
	"github.com/trick77/homeguard/internal/redirect"
)

const (
	// queryTimeout is how long a query waits, counted from its arrival, and how long all attempts of one upstream request
	// may take, counted from its start.
	queryTimeout = 5 * time.Second
	// blockedTTL is short: an allowed domain works again at once, not after the clients' caches expire.
	blockedTTL = 10
)

// Matcher decides about a normalized name for the clients of a policy.
type Matcher interface {
	Match(policy int64, name string) filter.Verdict
	// ListedExcept is the verdict of the lists of class filter.Resolvers or filter.Engines, which Match leaves out,
	// without their blocking rules for a domain that skip is true for; nil skips none.
	ListedExcept(class filter.Class, name string, skip func(domain string) bool) filter.Verdict
}

// Local sends the home network's own names to the resolver that knows them, usually the router.
type Local struct {
	Domains  []string // normalized; private reverse zones always belong to them
	Upstream Upstream // nil: private reverse lookups are answered with NXDOMAIN
}

// Options configures a Server.
type Options struct {
	Upstreams []Upstream // until SetUpstreams
	Local     Local
	Clients   []netip.Prefix
	CacheSize int
	Matcher   Matcher
	// Policy is the policy of a client, from memory only: called on every query. nil: always filter.DefaultPolicy.
	Policy func(client netip.Addr) int64
	// Frozen reports whether a client is a frozen device and a normalized name outside what it may ask for, and the
	// domain that would have to be added. From memory only, like Policy; nil: never.
	Frozen func(client netip.Addr, name string) (domain string, refused bool)
	// Banned reports whether a client is refused every name. From memory only, like Policy; nil: never.
	Banned func(client netip.Addr) bool
	// Check gets every query, those of clients not served too, and reports whether it belongs to the redirect check:
	// answered with NXDOMAIN, neither counted nor reported. The owner asks, it says nothing about the device. nil: never.
	Check    func(redirect.Query) bool
	Recorder event.Recorder // gets every other query of a served client; nil: nothing is reported
	Log      *slog.Logger
	Now      func() time.Time // for the pause, the rate limit, the cache and Activity; nil: time.Now
}

// failedWindow is what Stats.FailedLately covers: long enough to be seen, and a single failure is over soon.
const failedWindow = 10 * time.Minute

// Stats counts queries since the start. Failed ones are those that got no upstream's answer within their time, even if
// the request they shared with others brought one afterwards; the home network's own resolver does not count, detection
// works without it.
type Stats struct {
	Queries, Blocked, Cached, Failed uint64
	FailedLately                     uint64    // the part of Failed within the last 10 minutes
	LastFailed                       time.Time // zero for never

	Limited       uint64     // queries the rate limit dropped; not part of Queries
	LimitedLately uint64     // the part of Limited within the last 10 minutes
	LastLimited   netip.Addr // the client last dropped, the zero Addr for none
	LastLimitedAt time.Time

	CacheEntries, CacheSize         int    // now
	Evicted, ServedStale, Refreshed uint64 // cached answers pushed out for want of room, served expired, renewed after that
}

// activityMinutes is how many minutes Activity has.
const activityMinutes = 30

// Activity is how busy a Server was lately. Both series are oldest first and begin with the start.
type Activity struct {
	PerMinute    []uint64 // queries reported to the Recorder in each of the last 30 full minutes
	CacheBytes   int64    // estimated memory of the cached answers
	CacheHistory []int64  // CacheBytes every 10 minutes over the last 24 hours
}

// Server answers DNS queries.
type Server struct {
	opt     Options
	up      atomic.Pointer[pool]
	asked   *attempts // of every pool that was up
	local   *pool
	cache   *cache
	flights flights

	limit      *limiter
	background *background
	rewrites   atomic.Pointer[rewrites]
	decoys     atomic.Pointer[decoys]
	safeSearch atomic.Pointer[safeTables]
	keepDNS    atomic.Pointer[keepDNS]
	services   atomic.Pointer[serviceTables]

	rebindProtection atomic.Bool

	pausedUntil atomic.Pointer[time.Time]

	pauseMu      sync.RWMutex
	policyPauses map[int64]time.Time // the end of each policy's own pause

	queries, blocked, cached atomic.Uint64

	reportMu sync.Mutex
	reported recent // by minute

	failMu       sync.Mutex // guards what follows
	failed       uint64
	lastFailed   time.Time
	failedLately recent
}

// New returns a Server; Run serves it.
func New(o Options) *Server {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Policy == nil {
		o.Policy = func(netip.Addr) int64 { return filter.DefaultPolicy }
	}
	s := &Server{
		opt: o, asked: &attempts{}, cache: newCache(o.CacheSize, o.Now), flights: flights{byKey: map[flightKey]*flight{}},
		limit: newLimiter(o.Now, o.Log), background: newBackground(),
		failedLately: newRecent(failedWindow, time.Now()), reported: newRecent(time.Hour, o.Now()),
		policyPauses: map[int64]time.Time{},
	}
	s.SetUpstreams(o.Upstreams)
	s.SetRewrites(nil)
	s.SetDecoys(nil)
	s.SetSafeSearch(nil)
	s.SetKeepDNS(nil)
	s.SetServices(nil)
	s.SetPause(time.Time{})
	if o.Local.Upstream != nil {
		s.local = &pool{ups: []Upstream{o.Local.Upstream}, log: o.Log}
	}
	return s
}

// SetUpstreams asks ups from the next query on, in this order; none of them has failed yet. Queries under way finish on
// the old ones, whose idle connections are closed: ups must be new values.
func (s *Server) SetUpstreams(ups []Upstream) {
	old := s.up.Swap(&pool{ups: ups, log: s.opt.Log, count: s.asked})
	if old == nil {
		return
	}
	for _, u := range old.ups {
		closeIdle(u)
	}
}

// SetPause lets everything through until that time, in every policy; the zero time ends a pause.
func (s *Server) SetPause(until time.Time) { s.pausedUntil.Store(&until) }

// SetPolicyPause does the same for the clients of one policy. The two pauses do not touch each other.
func (s *Server) SetPolicyPause(policy int64, until time.Time) {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	if until.IsZero() {
		delete(s.policyPauses, policy)
		return
	}
	s.policyPauses[policy] = until
}

// paused reports whether blocking pauses for the clients of policy.
func (s *Server) paused(policy int64) bool {
	now := s.opt.Now()
	if now.Before(*s.pausedUntil.Load()) {
		return true
	}
	s.pauseMu.RLock()
	defer s.pauseMu.RUnlock()
	return now.Before(s.policyPauses[policy])
}

// SetRateLimit lets each client address ask perSecond queries, 0 for no limit, and three times that at once. Clients
// within exempt are never limited.
func (s *Server) SetRateLimit(perSecond int, exempt []netip.Prefix) {
	s.limit.configure(perSecond, exempt)
}

// SetCache changes the cache at once, also for the answers already in it.
func (s *Server) SetCache(o CacheOptions) { s.cache.configure(o) }

// ClearCache forgets every answer, also those still on their way.
func (s *Server) ClearCache() { s.cache.clear() }

// SearchCache returns how many cached answers there are for names that contain text, which is normalized, and the first
// limit of them by name and type. Only what a client would still get counts.
func (s *Server) SearchCache(text string, limit int) (matches int, entries []CacheEntry) {
	return s.cache.search(text, limit)
}

// RemoveCacheEntry forgets the answers for a normalized name and a type, also those still on their way. It returns 1,
// or 0 when there were none.
func (s *Server) RemoveCacheEntry(name string, qtype uint16) int {
	return s.cache.removeEntry(name, qtype)
}

// RemoveCacheMatching forgets the answers for all names that contain text, which is normalized, and returns how many
// names and types that were: expired ones too, so it may be more than SearchCache finds.
func (s *Server) RemoveCacheMatching(text string) int { return s.cache.removeMatching(text) }

// Stats returns the counters.
func (s *Server) Stats() Stats {
	s.failMu.Lock()
	st := Stats{
		Queries: s.queries.Load(), Blocked: s.blocked.Load(), Cached: s.cached.Load(),
		Failed: s.failed, FailedLately: s.failedLately.count(time.Now()), LastFailed: s.lastFailed,
	}
	s.failMu.Unlock()
	s.limit.stats(&st)
	entries, size, n := s.cache.stats()
	st.CacheEntries, st.CacheSize = entries, size
	st.Evicted, st.ServedStale, st.Refreshed = n.evicted, n.servedStale, n.refreshed
	return st
}

// Activity returns how busy the server was lately.
func (s *Server) Activity() Activity {
	var a Activity
	s.reportMu.Lock()
	a.PerMinute = s.reported.full(s.opt.Now(), activityMinutes)
	s.reportMu.Unlock()
	a.CacheBytes, a.CacheHistory = s.cache.memory()
	return a
}

func (s *Server) countReported() {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	s.reported.add(s.opt.Now(), 1)
}

// noteFailure notes that none of to answered.
func (s *Server) noteFailure(to *pool, err error) {
	s.countFailure(to)
	s.logFailure(err)
}

func (s *Server) logFailure(err error) { s.opt.Log.Warn("no upstream answered", logging.Err(err)) }

// countFailure counts one query, or one refresh, without an answer from to.
func (s *Server) countFailure(to *pool) {
	if to == s.local { // not != s.up: that may have been replaced meanwhile
		return
	}
	if s.background.ctx.Err() != nil { // cut off by the shutdown says nothing about the upstream
		return
	}
	s.failMu.Lock()
	defer s.failMu.Unlock()
	now := time.Now()
	s.failed++
	s.failedLately.add(now, 1)
	s.lastFailed = now
}

// Sockets are what a Server answers on.
type Sockets struct {
	UDP []net.PacketConn
	TCP []net.Listener
}

// Listen opens UDP and TCP on every address, or nothing. One socket per address, not one for all: FreeBSD sends a UDP
// answer from a shared one with an address of its own choice, and a client drops what the address it asked did not send.
func Listen(ctx context.Context, addrs []string) (Sockets, error) {
	var (
		lc net.ListenConfig
		sk Sockets
	)
	for _, addr := range addrs {
		pc, err := lc.ListenPacket(ctx, "udp", addr)
		if err != nil {
			sk.close()
			return Sockets{}, err
		}
		sk.UDP = append(sk.UDP, pc)
		l, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			sk.close()
			return Sockets{}, err
		}
		sk.TCP = append(sk.TCP, l)
	}
	return sk, nil
}

func (sk Sockets) close() {
	for _, pc := range sk.UDP {
		_ = pc.Close()
	}
	for _, l := range sk.TCP {
		_ = l.Close()
	}
}

// Run serves sk until ctx ends (nil) or one of its sockets fails, and closes all of them. It can be called once.
func (s *Server) Run(ctx context.Context, sk Sockets) error {
	defer s.background.stop()
	servers := make([]*dns.Server, 0, len(sk.UDP)+len(sk.TCP))
	for _, pc := range sk.UDP {
		servers = append(servers, &dns.Server{PacketConn: pc, Handler: s, UDPSize: dns.DefaultMsgSize})
	}
	for _, l := range sk.TCP {
		servers = append(servers, &dns.Server{Listener: l, Handler: s})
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
	sk.close()
	return err
}

// ServeDNS implements dns.Handler.
func (s *Server) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	arrived := time.Now()
	client, ok := clientAddr(w.RemoteAddr())
	served := ok && s.served(client)
	checking := s.opt.Check != nil && len(req.Question) == 1 && s.opt.Check(redirect.Query{
		Name: filter.Normalize(req.Question[0].Name), Qtype: req.Question[0].Qtype, ID: req.Id, Client: client, Served: served,
	})
	if !served {
		// An open resolver is an amplifier for attacks on others.
		_ = w.WriteMsg(new(dns.Msg).SetRcode(req, dns.RcodeRefused))
		return
	}
	if !s.limit.allow(client) {
		return // an answer, even a refusal, would keep a client that asks in a loop going
	}
	if checking {
		_ = w.WriteMsg(finish(req, status(req, dns.RcodeNameError)))
		return
	}
	s.queries.Add(1)
	policy := s.opt.Policy(client)
	m, d := s.resolve(context.Background(), arrived.Add(queryTimeout), req, client, s.opt.Matcher, policy,
		s.safeSearch.Load().of(policy))
	resp := finish(req, m)
	explain(resp, d)
	// Before Truncate, which may drop the address the client then fetches over TCP.
	ev := newEvent(req, resp, d)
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
	if s.opt.Recorder != nil {
		ev.Time, ev.Client, ev.Duration = arrived, client, time.Since(arrived)
		s.countReported()
		s.opt.Recorder.Record(ev)
	}
}

// decision is what resolve decided besides the message.
type decision struct {
	result     event.Result
	passed     event.Result // what blocking would have made of it, "" when it is not paused or had no objection
	rewritten  bool
	safeSearch bool // Safe Search made the answer
	decoy      bool // rule is the decoy that covers the name
	frozen     bool // rule is the domain a frozen device was refused, or would have been without the pause
	ownDNS     bool // the name of another encrypted resolver; rule is its host if that is why it was refused, or passed
	service    bool // rule is the domain of a service the policy blocks, and why the name was refused, or passed
	banned     bool // the device is refused every name
	rebind     bool // rule is the address at home the name led to, and why the answer was refused, or passed
	cached     bool // the upstream's answer came from the cache, even if a block replaced it
	upstream   bool // an upstream was asked, even if a block replaced its answer
	listID     int64
	rule       string

	freeUntil time.Time // of held: the end of the free time that lets the name of a blocked service through
}

// blockedBy is the decision of a blocking verdict; cached and asked are what forward returned.
func blockedBy(v filter.Verdict, cached, asked bool) decision {
	d := decision{result: event.AdBlocked, cached: cached, upstream: asked, listID: v.ListID, rule: v.Rule}
	if v.Class == filter.Threat {
		d.result = event.ThreatBlocked
	}
	return d
}

// cutTTLs is for an answer only a pause lets through: the clients' caches would keep the name working long after it.
// resp is the client's own, the cache keeps another copy.
func cutTTLs(resp *dns.Msg) {
	eachTTL(resp, func(ttl time.Duration) time.Duration { return min(ttl, blockedTTL*time.Second) })
}

// pass lets resp through despite a blocking verdict, while blocking is paused.
func pass(resp *dns.Msg, v filter.Verdict, cached, asked bool) (*dns.Msg, decision) {
	cutTTLs(resp)
	d := blockedBy(v, cached, asked)
	d.result, d.passed = event.Allowed, d.result
	return resp, d
}

// newEvent describes the answer resp to req; who asked and when is left to the caller.
func newEvent(req, resp *dns.Msg, d decision) event.Event {
	e := event.Event{
		Result: d.result, Passed: d.passed, Rewritten: d.rewritten, SafeSearch: d.safeSearch, Decoy: d.decoy,
		Frozen: d.frozen, OwnDNS: d.ownDNS, Service: d.service, Banned: d.banned, Rebind: d.rebind, Cached: d.cached,
		Upstream: d.upstream, Rcode: resp.Rcode, ListID: d.listID, Rule: d.rule,
	}
	if len(req.Question) > 0 {
		e.Name, e.Qtype = filter.Normalize(req.Question[0].Name), req.Question[0].Qtype
	}
	if d.result == event.Allowed { // a blocked answer holds our placeholder, not an address
		e.Answer = firstAddr(resp)
	}
	return e
}

func firstAddr(m *dns.Msg) netip.Addr {
	for _, rr := range m.Answer {
		var ip net.IP
		switch rr := rr.(type) {
		case *dns.A:
			ip = rr.A
		case *dns.AAAA:
			ip = rr.AAAA
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			return a.Unmap()
		}
	}
	return netip.Addr{}
}

// Resolver looks names up as the server does, but blocks none: a blocklist that blocks its own host would never get
// its correction. In memory, so it needs neither the listener nor the host's resolver, which often is this server.
func (s *Server) Resolver() *net.Resolver { return NewResolver(s.AnswerUnfiltered) }

// AnswerUnfiltered is the answer to req as Resolver gets it. The end of ctx cuts a query off early.
func (s *Server) AnswerUnfiltered(ctx context.Context, req *dns.Msg) *dns.Msg {
	// Without Safe Search, whatever the default policy says. Not reported: no client asked.
	m, _ := s.resolve(ctx, time.Now().Add(queryTimeout), req, netip.Addr{}, blockNothing{}, filter.DefaultPolicy, nil)
	return finish(req, m)
}

// NewResolver returns a resolver whose questions answer answers, in memory.
func NewResolver(answer func(ctx context.Context, req *dns.Msg) *dns.Msg) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			client, server := net.Pipe()
			go serveStream(ctx, &dns.Conn{Conn: server}, answer)
			return client, nil
		},
	}
}

// serveStream serves c, DNS over a stream, until the other end closes it.
func serveStream(ctx context.Context, c *dns.Conn, answer func(context.Context, *dns.Msg) *dns.Msg) {
	defer func() { _ = c.Close() }()
	for {
		req, err := c.ReadMsg()
		if err != nil {
			return
		}
		if err := c.WriteMsg(answer(ctx, req)); err != nil {
			return
		}
	}
}

// blockNothing allows every name as the owner's own domains do: that lifts a decoy too.
type blockNothing struct{}

func (blockNothing) Match(int64, string) filter.Verdict {
	return filter.Verdict{Allowed: true, Source: "allow"}
}

func (blockNothing) ListedExcept(filter.Class, string, func(string) bool) filter.Verdict {
	return filter.Verdict{}
}

// clientAddr is the address in a, unmapped and without a zone.
func clientAddr(a net.Addr) (netip.Addr, bool) {
	var (
		ip   net.IP
		port int
		zone string
	)
	switch a := a.(type) {
	case *net.UDPAddr:
		if a != nil {
			ip, port, zone = a.IP, a.Port, a.Zone
		}
	case *net.TCPAddr:
		if a != nil {
			ip, port, zone = a.IP, a.Port, a.Zone
		}
	}
	// Not AddrPort: it cuts a port out of range and drops an IPv4 zone, where parsing refuses both.
	if addr, ok := netip.AddrFromSlice(ip); ok && port >= 0 && port <= 65535 {
		if addr = addr.Unmap(); zone == "" || addr.Is6() {
			return addr, true
		}
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}

func (s *Server) served(ip netip.Addr) bool {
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

// resolve is the answer to req for a client of policy, the zero Addr for none, with the Safe Search of safe, nil for
// none. The query's budget ends at deadline. It is no deadline of ctx yet: that costs a timer, and most answers wait
// for nobody.
func (s *Server) resolve(
	ctx context.Context, deadline time.Time, req *dns.Msg, client netip.Addr, by Matcher, policy int64, safe *safeTable,
) (*dns.Msg, decision) {
	allowed := decision{result: event.Allowed}
	if req.Opcode != dns.OpcodeQuery {
		return status(req, dns.RcodeNotImplemented), allowed
	}
	if len(req.Question) != 1 {
		return status(req, dns.RcodeFormatError), allowed
	}
	q := req.Question[0]
	switch q.Qtype {
	case dns.TypeANY, dns.TypeAXFR, dns.TypeIXFR:
		return status(req, dns.RcodeNotImplemented), allowed
	}
	if q.Qclass != dns.ClassINET {
		return status(req, dns.RcodeNotImplemented), allowed
	}
	name := filter.Normalize(q.Name)
	if below(name, "use-application-dns.net") {
		// A browser asks for it before it moves to its own encrypted DNS, past this server; NXDOMAIN keeps it here.
		return status(req, dns.RcodeNameError), allowed
	}
	if below(name, "resolver.arpa") {
		// Discovery of encrypted resolvers: the upstream's answer would send clients there directly (RFC 9462).
		return status(req, dns.RcodeSuccess), allowed
	}
	// Before the rewrites and the local names: nothing should ever ask for a decoy, wherever it would be answered.
	decoy := s.decoyOf(name, by, policy)
	if s.opt.Banned != nil && client.IsValid() && s.opt.Banned(client) {
		return s.refuseBanned(req, name, decoy, by.Match(policy, name))
	}
	if decoy == "" {
		return s.answerOwn(ctx, deadline, req, name, client, by, policy, safe)
	}
	if !s.paused(policy) {
		return s.block(req), decision{result: event.ThreatBlocked, decoy: true, rule: decoy}
	}
	m, d := s.answerOwn(ctx, deadline, req, name, client, by, policy, safe)
	if d.result == event.Allowed {
		cutTTLs(m)
		d.passed, d.decoy, d.frozen, d.service, d.rule, d.listID = event.ThreatBlocked, true, false, false, decoy, 0
	}
	return m, d
}

// refuseBanned is the answer to req for a banned device, whatever a pause or the owner's own rules say: they are about
// names, the ban is about the device. A threat stays one, or nobody would hear that the device is infected.
func (s *Server) refuseBanned(req *dns.Msg, name, decoy string, v filter.Verdict) (*dns.Msg, decision) {
	if decoy != "" {
		return s.block(req), decision{result: event.ThreatBlocked, decoy: true, rule: decoy}
	}
	// A list counts only where it does for every other device: not for a name the owner answers, nor for the home's own.
	counts := true
	if s.rewrites.Load().match(name) != nil {
		counts = false
	} else if privateReverse(name) || s.isLocal(name) {
		v, counts = ownBlock(v)
	}
	if counts && v.Blocked && v.Class == filter.Threat {
		return s.block(req), blockedBy(v, false, false)
	}
	d := decision{result: event.AdBlocked, banned: true}
	if _, _, known := owndns.Find(name); known {
		// As with "DNS stays here": only NXDOMAIN tells an Apple device to do without its relay.
		s.blocked.Add(1)
		return status(req, dns.RcodeNameError), d
	}
	// Not REFUSED: a client would turn to its other resolver.
	return s.block(req), d
}

// answerOwn is the answer to req, a question for name, whatever the decoys say.
func (s *Server) answerOwn(
	ctx context.Context, deadline time.Time, req *dns.Msg, name string, client netip.Addr, by Matcher, policy int64,
	safe *safeTable,
) (*dns.Msg, decision) {
	// Before all else: the owner's own answer wins over every list and over the router's.
	if rw := s.rewrites.Load().match(name); rw != nil {
		return s.rewritten(ctx, deadline, req, name, rw, by, policy)
	}
	return s.answerSafe(ctx, deadline, req, name, client, by, policy, safe)
}

// answer is the answer to req, a question for name, without the owner's rewrites, without Safe Search, for frozen
// devices too and whatever DNS has to stay here: the target of a rewrite is the owner's choice as a whole.
func (s *Server) answer(
	ctx context.Context, deadline time.Time, req *dns.Msg, name string, by Matcher, policy int64,
) (*dns.Msg, decision) {
	return s.answerSafe(ctx, deadline, req, name, netip.Addr{}, by, policy, nil)
}

// answerSafe is answer with the Safe Search of safe, nil for none, and held to what client may ask for: a frozen device
// its own domains, in a policy that keeps DNS here no other encrypted resolver, and no service the policy blocks. The
// zero Addr is no client.
func (s *Server) answerSafe(
	ctx context.Context, deadline time.Time, req *dns.Msg, name string, client netip.Addr, by Matcher, policy int64, safe *safeTable,
) (*dns.Msg, decision) {
	// The filter comes before the cache: a name blocked meanwhile never comes out of it.
	v, paused := by.Match(policy, name), s.paused(policy)
	if privateReverse(name) || s.isLocal(name) {
		return s.answerLocal(ctx, deadline, req, name, v, paused)
	}
	if v.Blocked && !paused {
		return s.block(req), blockedBy(v, false, false)
	}
	// Also after the lists, or a threat would lose its name.
	held := s.held(client, name, v, by, policy, safe)
	refused := held.result != event.Allowed
	if refused && !paused {
		if held.frozen || held.service {
			return s.block(req), held
		}
		s.blocked.Add(1)
		return status(req, dns.RcodeNameError), held
	}
	m, d := s.answerUnlisted(ctx, deadline, req, name, by, policy, safe, v, paused)
	d.ownDNS = held.ownDNS && d.result == event.Allowed
	if !held.freeUntil.IsZero() {
		endWith(m, held.freeUntil.Sub(s.opt.Now()))
	}
	// What a list would have done comes first, as without the pause; so does a threat found behind the name.
	if refused && !v.Blocked && d.passed != event.ThreatBlocked {
		cutTTLs(m)
		d.passed, d.frozen, d.service, d.rule, d.listID = held.result, held.frozen, held.service, held.rule, held.listID
	}
	if client.IsValid() { // the target of a rewrite is the owner's choice, and homeguard's own lookups are no browser's
		return s.keepOut(req, m, name, v, d, paused)
	}
	return m, d
}

// answerLocal is the answer to req for a name of the home network's own, whose verdict is v. Only the owner's own blocks
// count: a list, somebody else's text, must not cut the home off from itself.
func (s *Server) answerLocal(
	ctx context.Context, deadline time.Time, req *dns.Msg, name string, v filter.Verdict, paused bool,
) (*dns.Msg, decision) {
	own, blocked := ownBlock(v)
	if blocked && !paused {
		return s.block(req), blockedBy(own, false, false)
	}
	// A device that calls itself wpad gets that name from many routers, and browsers that look for a proxy would send it
	// their traffic. Also while paused: nobody misses the answer. The owner's rewrite brings it back, or an allow domain
	// that names wpad itself: one for the whole home is not meant for this.
	wanted := ownAllow(v) && s.isProxyDiscovery(v.Rule)
	if s.local == nil || s.isProxyDiscovery(name) && !wanted {
		return status(req, dns.RcodeNameError), decision{result: event.Allowed}
	}
	resp, cached, asked := s.forward(ctx, deadline, s.local, req, name)
	if blocked {
		return pass(resp, own, cached, asked)
	}
	return resp, decision{result: event.Allowed, cached: cached, upstream: asked}
}

// held is the decision on what client may ask for, whatever a pause says: event.Allowed, or why name, whose verdict is
// v, is refused. ownDNS is set for every name of a resolver that ships in the binary, for one that only a list knows
// when it is refused for that.
func (s *Server) held(
	client netip.Addr, name string, v filter.Verdict, by Matcher, policy int64, safe *safeTable,
) decision {
	d := decision{result: event.Allowed}
	if !client.IsValid() {
		return d
	}
	_, host, known := owndns.Find(name)
	d.ownDNS = known
	if ownAllow(v) {
		return d
	}
	// Before the freeze: only NXDOMAIN tells an Apple device to do without its relay.
	if s.keepDNS.Load().of(policy) {
		if known {
			d.result, d.rule = event.AdBlocked, host
			return d
		}
		if listed := by.ListedExcept(filter.Resolvers, name, nil); listed.Blocked {
			d.result, d.ownDNS, d.rule, d.listID = event.AdBlocked, true, listed.Rule, listed.ListID
			return d
		}
	}
	// Before the freeze too: the owner blocked the service, a signal for every try would say nothing new.
	if blocked := s.services.Load().of(policy); blocked.find(name) != "" {
		until, free := blocked.free.Until(s.opt.Now())
		if !free {
			d.result, d.service, d.rule = event.AdBlocked, true, blocked.find(name)
			return d
		}
		d.freeUntil = until
	}
	// The profile never learns a name Safe Search redirects, so a freeze would cut the device off from it.
	if s.opt.Frozen == nil || safe.find(name).Redirect != "" {
		return d
	}
	if domain, refused := s.opt.Frozen(client, name); refused {
		d.result, d.frozen, d.rule = event.AdBlocked, true, domain
	}
	return d
}

// answerUnlisted is the rest of answerSafe, for a name whose verdict v does not block it, or only without the pause.
func (s *Server) answerUnlisted(
	ctx context.Context, deadline time.Time, req *dns.Msg, name string, by Matcher, policy int64, safe *safeTable,
	v filter.Verdict, paused bool,
) (*dns.Msg, decision) {
	found := safe.find(name)
	if found.Redirect != "" { // also while paused: a redirect is no block
		return s.redirected(ctx, deadline, req, found.Redirect, v, by, policy, paused)
	}
	if !v.Blocked && !ownAllow(v) {
		if engine := engineBlock(found, by, name); engine.Blocked {
			v = engine
			if !paused {
				d := blockedBy(v, false, false)
				d.safeSearch = true
				return s.block(req), d
			}
		}
	}
	resp, cached, asked := s.forward(ctx, deadline, s.up.Load(), req, name)
	if v.Blocked {
		// A block would have ended here, but now the client gets the whole chain: an ad's name must not hide a threat.
		if v.Class != filter.Threat {
			if alias := blockedAlias(resp, by, policy); alias.Class == filter.Threat {
				v = alias
			}
		}
		return pass(resp, v, cached, asked)
	}
	// The owner and a threat list vouch for all behind the name, the exception of an ads or allow list only says that
	// it is no ad.
	if !v.Allowed || v.Class == filter.Ads || v.Class == filter.Allow {
		if alias := blockedAlias(resp, by, policy); alias.Blocked && (!v.Allowed || alias.Class == filter.Threat) {
			if paused {
				return pass(resp, alias, cached, asked)
			}
			return s.block(req), blockedBy(alias, cached, asked)
		}
	}
	return resp, decision{result: event.Allowed, cached: cached, upstream: asked}
}

// blockedAlias returns the verdict on the CNAMEs to blocked names, the zero Verdict for none: trackers hide behind a
// subdomain of the site itself. The first threat wins over the first ad: only a threat raises an alarm, so an ad
// before it in the chain must not hide it.
func blockedAlias(m *dns.Msg, by Matcher, policy int64) filter.Verdict {
	var first filter.Verdict
	for _, rr := range m.Answer {
		c, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		v := by.Match(policy, filter.Normalize(c.Target))
		if v.Blocked && v.Class == filter.Threat {
			return v
		}
		if v.Blocked && !first.Blocked {
			first = v
		}
	}
	return first
}

// forward returns the answer of to, whether it came from the cache, and whether to was asked for it. A refresh in the
// background does not count: the client's answer did not wait for it. The query waits until deadline.
func (s *Server) forward(
	ctx context.Context, deadline time.Time, to *pool, req *dns.Msg, name string,
) (m *dns.Msg, cached, asked bool) {
	k := key{name: name, qtype: req.Question[0].Qtype, cd: req.CheckingDisabled, ad: req.AuthenticatedData}
	if opt := req.IsEdns0(); opt != nil {
		k.do = opt.Do()
	}
	f := s.cache.lookup(k)
	if f.refresh {
		s.refresh(to, k, f.generation)
	}
	if f.msg != nil {
		s.cached.Add(1)
		return f.msg, true, false
	}
	m, cached, asked = s.share(ctx, deadline, flightKey{to, k, f.generation})
	if m == nil {
		m = status(req, dns.RcodeServerFailure)
	}
	return m, cached, asked
}

// question is a message of our own: a client's EDNS options (its subnet, its cookie) stay in the house.
func (k key) question() *dns.Msg {
	q := new(dns.Msg).SetQuestion(dns.Fqdn(k.name), k.qtype)
	q.CheckingDisabled, q.AuthenticatedData = k.cd, k.ad
	q.SetEdns0(ednsSize, k.do)
	return q
}

func (s *Server) block(req *dns.Msg) *dns.Msg {
	s.blocked.Add(1)
	return blockedAnswer(req)
}

// blockedAnswer is the unspecified address, which clients give up on at once; other types exist without data.
func blockedAnswer(req *dns.Msg) *dns.Msg {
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

// isProxyDiscovery reports the names a browser asks for to find a proxy by itself (WPAD): wpad in a local domain, in any
// part of it that has a search domain of its own, and all below.
func (s *Server) isProxyDiscovery(name string) bool {
	for _, d := range s.opt.Local.Domains {
		host, ok := strings.CutSuffix(name, "."+d)
		if ok && slices.Contains(strings.Split(host, "."), "wpad") {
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

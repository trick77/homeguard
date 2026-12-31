package dnsproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/redirect"
)

type matcher map[string]filter.Verdict

func (m matcher) Match(_ int64, name string) filter.Verdict { return m[name] }

func (matcher) ListedExcept(filter.Class, string, func(string) bool) filter.Verdict {
	return filter.Verdict{}
}

// policies is a matcher per policy.
type policies map[int64]matcher

func (p policies) Match(policy int64, name string) filter.Verdict { return p[policy][name] }

func (policies) ListedExcept(filter.Class, string, func(string) bool) filter.Verdict {
	return filter.Verdict{}
}

// recorder is a ResponseWriter for a client at addr.
type recorder struct {
	dns.ResponseWriter
	addr net.Addr
	msg  *dns.Msg
}

func (r *recorder) RemoteAddr() net.Addr { return r.addr }

func (r *recorder) WriteMsg(m *dns.Msg) error {
	r.msg = m
	_, err := m.Pack()
	return err
}

func udp(ip string) net.Addr {
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 4000))
}

// textAddr is a net.Addr of a type clientAddr does not know.
type textAddr string

func (textAddr) Network() string  { return "text" }
func (a textAddr) String() string { return string(a) }

func TestClientAddr(t *testing.T) {
	v4, v6 := net.IP{192, 168, 1, 20}, net.ParseIP("fe80::1")
	mapped := net.ParseIP("192.168.1.20") // 16 bytes
	for _, tc := range []struct {
		name string
		addr net.Addr
		want string // empty: refused
	}{
		{"udp v4", &net.UDPAddr{IP: v4, Port: 4000}, "192.168.1.20"},
		{"tcp v4", &net.TCPAddr{IP: v4, Port: 4000}, "192.168.1.20"},
		{"udp mapped", &net.UDPAddr{IP: mapped, Port: 4000}, "192.168.1.20"},
		{"tcp mapped", &net.TCPAddr{IP: mapped, Port: 4000}, "192.168.1.20"},
		{"udp v6", &net.UDPAddr{IP: v6, Port: 4000}, "fe80::1"},
		{"udp v6 zone", &net.UDPAddr{IP: v6, Port: 4000, Zone: "eth0"}, "fe80::1"},
		{"tcp v6 zone", &net.TCPAddr{IP: v6, Port: 4000, Zone: "eth0"}, "fe80::1"},
		{"udp v4 zone", &net.UDPAddr{IP: v4, Port: 4000, Zone: "eth0"}, ""},
		{"udp mapped zone", &net.UDPAddr{IP: mapped, Port: 4000, Zone: "eth0"}, ""},
		{"udp port 0", &net.UDPAddr{IP: v4}, "192.168.1.20"},
		{"udp port 65535", &net.UDPAddr{IP: v4, Port: 65535}, "192.168.1.20"},
		{"udp port too large", &net.UDPAddr{IP: v4, Port: 65536}, ""},
		{"udp port negative", &net.UDPAddr{IP: v4, Port: -1}, ""},
		{"udp nil ip", &net.UDPAddr{Port: 4000}, ""},
		{"udp empty ip", &net.UDPAddr{IP: net.IP{}, Port: 4000}, ""},
		{"tcp nil ip", &net.TCPAddr{Port: 4000}, ""},
		{"udp ip of 5 bytes", &net.UDPAddr{IP: net.IP{1, 2, 3, 4, 5}, Port: 4000}, ""},
		{"udp nil pointer", (*net.UDPAddr)(nil), ""},
		{"tcp nil pointer", (*net.TCPAddr)(nil), ""},
		{"other type", textAddr("192.168.1.20:4000"), "192.168.1.20"},
		{"other type mapped", textAddr("[::ffff:192.168.1.20]:4000"), "192.168.1.20"},
		{"other type unparsable", textAddr("pipe"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want netip.Addr
			if tc.want != "" {
				want = netip.MustParseAddr(tc.want)
			}
			got, ok := clientAddr(tc.addr)
			if got != want || ok != (tc.want != "") {
				t.Errorf("clientAddr = %v, %v; want %v, %v", got, ok, want, tc.want != "")
			}
			// The address's text, parsed, says the same.
			ap, err := netip.ParseAddrPort(tc.addr.String())
			if text := ap.Addr().Unmap().WithZone(""); got != text || ok != (err == nil) {
				t.Errorf("clientAddr = %v, %v; the text %q gives %v, %v", got, ok, tc.addr, text, err)
			}
		})
	}
}

func ask(s *Server, q *dns.Msg) *dns.Msg {
	r := &recorder{addr: udp("192.168.1.20")}
	s.ServeDNS(r, q)
	return r.msg
}

// records is an upstream that answers every question with the given records.
func records(t *testing.T, rrs ...string) *fake {
	return &fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(q)
		for _, s := range rrs {
			m.Answer = append(m.Answer, rr(t, s))
		}
		m.SetEdns0(ednsSize, false)
		return m, nil
	}}
}

type serialUpstream struct {
	mu sync.Mutex
	up Upstream
}

func serial(up Upstream) *serialUpstream { return &serialUpstream{up: up} }

func (s *serialUpstream) String() string  { return s.up.String() }
func (s *serialUpstream) Address() string { return s.up.Address() }
func (s *serialUpstream) Encrypted() bool { return s.up.Encrypted() }

func (s *serialUpstream) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.up.Exchange(ctx, q)
}

func newTestServer(up Upstream, m matcher, change ...func(*Options)) *Server {
	o := Options{Upstreams: []Upstream{up}, CacheSize: 100, Matcher: m, Log: slog.New(slog.DiscardHandler)}
	for _, c := range change {
		c(&o)
	}
	return New(o)
}

func TestResolver_ignoresTheBlocklists(t *testing.T) {
	up := &fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{rr(t, "lists.example. 60 IN A 192.0.2.1")}
		}
		return m, nil
	}}
	// One upstream call at a time: the resolver asks for A and AAAA in parallel.
	s := newTestServer(serial(up), matcher{"lists.example": {Blocked: true}})
	got, err := s.Resolver().LookupHost(waittest.Context(t), "lists.example.")
	if err != nil || len(got) != 1 || got[0] != "192.0.2.1" {
		t.Errorf("lookup = %v, %v", got, err)
	}
}

func TestForward_answersFromTheCacheNextTime(t *testing.T) {
	up := records(t, "a.example. 60 IN A 192.0.2.1")
	s := newTestServer(up, nil)
	for i, name := range []string{"a.example.", "A.Example."} {
		q := query(name)
		m := ask(s, q)
		if m.Id != q.Id || m.Question[0].Name != name || len(m.Answer) != 1 || !m.RecursionAvailable || len(m.Extra) != 0 {
			t.Errorf("answer %d = %v", i, m)
		}
	}
	if up.calls != 1 {
		t.Errorf("upstream calls = %d, want 1", up.calls)
	}
	if got, want := s.Stats(), (Stats{Queries: 2, Cached: 1, CacheEntries: 1, CacheSize: 100}); got != want {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
}

func TestForward_keepsTheClientsOptionsInTheHouse(t *testing.T) {
	var got *dns.Msg
	s := newTestServer(&fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
		got = q
		return new(dns.Msg).SetReply(q), nil
	}}, nil)
	q := query("a.example.")
	q.SetEdns0(4096, true)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0011223344556677"}}
	m := ask(s, q)
	opt := got.IsEdns0()
	if opt == nil || !opt.Do() || len(opt.Option) != 0 {
		t.Errorf("upstream got %v", got)
	}
	if o := m.IsEdns0(); o == nil || !o.Do() {
		t.Errorf("client got %v", m)
	}
}

func TestBlock(t *testing.T) {
	up := records(t)
	s := newTestServer(up, matcher{"ads.example": {Blocked: true}})
	for qtype, want := range map[uint16]string{dns.TypeA: "0.0.0.0", dns.TypeAAAA: "::", dns.TypeHTTPS: ""} {
		m := ask(s, new(dns.Msg).SetQuestion("Ads.example.", qtype))
		var got string
		for _, r := range m.Answer {
			switch r := r.(type) {
			case *dns.A:
				got = r.A.String()
			case *dns.AAAA:
				got = r.AAAA.String()
			}
		}
		if m.Rcode != dns.RcodeSuccess || got != want {
			t.Errorf("%s = %q (%d), want %q", dns.TypeToString[qtype], got, m.Rcode, want)
		}
	}
	if up.calls != 0 || s.Stats().Blocked != 3 {
		t.Errorf("calls = %d, stats = %+v", up.calls, s.Stats())
	}
}

func TestBlock_aliasOfABlockedName(t *testing.T) {
	chain := []string{"a.shop.example. 60 IN CNAME t.tracker.example.", "t.tracker.example. 60 IN A 192.0.2.1"}
	blocked := matcher{"t.tracker.example": {Blocked: true}}
	s := newTestServer(records(t, chain...), blocked)
	for range 2 { // the second time from the cache
		if m := ask(s, query("a.shop.example.")); len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
			t.Errorf("answer = %v", m)
		}
	}
	blocked["a.shop.example"] = filter.Verdict{Allowed: true}
	if m := ask(s, query("a.shop.example.")); len(m.Answer) != 2 {
		t.Errorf("allowed name = %v", m)
	}
}

// Who allowed the name decides what may hide behind it.
func TestBlock_aliasOfAnAllowedName(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed filter.Verdict
		target  filter.Class
		want    event.Result
	}{
		{"ads exception, threat", filter.Verdict{Allowed: true, Class: filter.Nuisance}, filter.Threat, event.ThreatBlocked},
		{"ads exception, ad", filter.Verdict{Allowed: true, Class: filter.Nuisance}, filter.Nuisance, event.Allowed},
		{"allow list, threat", filter.Verdict{Allowed: true, Class: filter.Allow}, filter.Threat, event.ThreatBlocked},
		{"allow list, ad", filter.Verdict{Allowed: true, Class: filter.Allow}, filter.Nuisance, event.Allowed},
		{"threat exception", filter.Verdict{Allowed: true, Class: filter.Threat}, filter.Threat, event.Allowed},
		{"owner", filter.Verdict{Allowed: true}, filter.Threat, event.Allowed},
	} {
		events, report := reportTo()
		s := newTestServer(records(t, "a.shop.example. 60 IN CNAME c.evil.example.", "c.evil.example. 60 IN A 192.0.2.1"),
			matcher{"a.shop.example": tc.allowed, "c.evil.example": {Blocked: true, Class: tc.target}}, report)
		ask(s, query("a.shop.example."))
		if got := nextEvent(t, events); got.Result != tc.want {
			t.Errorf("%s = %+v, want %s", tc.name, got, tc.want)
		}
	}
}

// Two clients in two policies, and only the first one's blocks. The upstream's answers are shared through the cache.
func TestPolicies(t *testing.T) {
	const a, b = "192.168.1.20", "192.168.1.21"
	clock := newClock()
	events, report := reportTo()
	tracker := filter.Verdict{Blocked: true, Class: filter.Nuisance, ListID: 3, Rule: "tracker.example"}
	up := &fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(q)
		if q.Question[0].Name == "a.shop.example." {
			m.Answer = append(m.Answer, rr(t, "a.shop.example. 60 IN CNAME tracker.example."))
		}
		m.Answer = append(m.Answer, rr(t, "tracker.example. 60 IN A 192.0.2.1"))
		return m, nil
	}}
	s := newTestServer(up, nil, report, func(o *Options) {
		o.Now = clock.now
		o.Matcher = policies{7: {"tracker.example": tracker}}
		o.Policy = func(client netip.Addr) int64 {
			return map[string]int64{a: 7, b: 8}[client.String()]
		}
	})
	s.SetRewrites([]Rewrite{{"mine.example", "tracker.example"}})
	check := func(when, client string, result, passed event.Result) {
		t.Helper()
		for _, name := range []string{"tracker.example.", "a.shop.example.", "mine.example."} {
			r := &recorder{addr: udp(client)}
			s.ServeDNS(r, query(name))
			got := nextEvent(t, events)
			if got.Client.String() != client || got.Result != result || got.Passed != passed {
				t.Errorf("%s: %s for %s = %+v, want %q, passed %q", when, name, client, got, result, passed)
			}
			last := r.msg.Answer[len(r.msg.Answer)-1]
			if blocked := last.(*dns.A).A.Equal(net.IPv4zero); blocked != (result != event.Allowed) {
				t.Errorf("%s: %s for %s answered %v", when, name, client, r.msg)
			}
			if passed != "" && last.Header().Ttl > blockedTTL {
				t.Errorf("%s: %s for %s: TTL %d outlives the pause", when, name, client, last.Header().Ttl)
			}
		}
	}
	check("no pause", b, event.Allowed, "")
	check("no pause", a, event.Blocked, "")

	s.SetPolicyPause(8, clock.now().Add(time.Hour))
	check("the other policy's pause", a, event.Blocked, "")
	s.SetPolicyPause(7, clock.now().Add(time.Minute))
	check("own pause", a, event.Allowed, event.Blocked)
	check("own pause", b, event.Allowed, "")
	clock.add(time.Minute)
	check("own pause over", a, event.Blocked, "")

	s.SetPolicyPause(7, clock.now().Add(time.Minute))
	s.SetPause(time.Time{})
	check("the end of the global pause", a, event.Allowed, event.Blocked)
	s.SetPolicyPause(7, time.Time{})
	check("own pause ended", a, event.Blocked, "")
	s.SetPause(clock.now().Add(time.Minute))
	check("global pause", a, event.Allowed, event.Blocked)
}

// Only the policy that is paused lets its client through.
func TestSetPolicyPause_onlyItsOwn(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	s := newTestServer(anyName(t), matcher{"ads.example": {Blocked: true, Class: filter.Nuisance}}, report,
		func(o *Options) {
			o.Now = clock.now
			o.Policy = func(client netip.Addr) int64 { return int64(client.As4()[3]) }
		})
	s.SetPolicyPause(20, clock.now().Add(time.Minute))
	for client, want := range map[string][2]event.Result{
		"192.168.1.20": {event.Allowed, event.Blocked}, "192.168.1.21": {event.Blocked, ""},
	} {
		s.ServeDNS(&recorder{addr: udp(client)}, query("ads.example."))
		if got := nextEvent(t, events); got.Result != want[0] || got.Passed != want[1] {
			t.Errorf("%s = %+v, want %q", client, got, want)
		}
	}
	s.SetPolicyPause(20, time.Time{})
	if len(s.policyPauses) != 0 {
		t.Errorf("pauses kept: %v", s.policyPauses)
	}
}

// reportTo makes the server report to the returned channel.
func reportTo() (chan event.Event, func(*Options)) {
	events := make(chan event.Event, 100) // more than any test asks: Record must not block
	return events, func(o *Options) { o.Recorder = event.Func(func(e event.Event) { events <- e }) }
}

// nextEvent returns the next event without its times, after checking them.
func nextEvent(t *testing.T, events <-chan event.Event) event.Event {
	t.Helper()
	e := waittest.Recv(t, "an event", events)
	if e.Time.IsZero() || e.Duration < 0 {
		t.Errorf("time = %v, duration = %v", e.Time, e.Duration)
	}
	e.Time, e.Duration = time.Time{}, 0
	return e
}

func TestReport(t *testing.T) {
	client, answer := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("192.0.2.1")
	chain := []string{"a.example. 60 IN CNAME b.example.", "b.example. 60 IN A 192.0.2.1"}
	events, report := reportTo()
	s := newTestServer(records(t, chain...), matcher{
		"ads.example":    {Blocked: true, Class: filter.Nuisance, ListID: 3, Rule: "ads.example"},
		"x.evil.example": {Blocked: true, Class: filter.Threat, ListID: 4, Rule: "evil.example"},
		"ok.example":     {Allowed: true, Rule: "ok.example"},
	}, report)
	allowed := event.Event{
		Client: client, Name: "a.example", Qtype: dns.TypeA, Result: event.Allowed, Upstream: true, Answer: answer,
	}
	again := allowed
	again.Cached, again.Upstream = true, false
	byRule := allowed
	byRule.Name = "ok.example"
	ad := event.Event{
		Client: client, Name: "ads.example", Qtype: dns.TypeA, Result: event.Blocked, ListID: 3, Rule: "ads.example",
	}
	threat := event.Event{
		Client: client, Name: "x.evil.example", Qtype: dns.TypeA, Result: event.ThreatBlocked, ListID: 4,
		Rule: "evil.example",
	}
	canary := event.Event{
		Client: client, Name: "use-application-dns.net", Qtype: dns.TypeA, Result: event.Allowed,
		Rcode: dns.RcodeNameError,
	}
	for _, tc := range []struct {
		name string
		want event.Event
	}{
		{"A.Example.", allowed},
		{"a.example.", again},
		{"ok.example.", byRule},
		{"ads.example.", ad},
		{"ads.example.", ad}, // blocked by its own name: never cached
		{"x.evil.example.", threat},
		{"use-application-dns.net.", canary},
	} {
		ask(s, query(tc.name))
		if got := nextEvent(t, events); got != tc.want {
			t.Errorf("%s = %+v, want %+v", tc.name, got, tc.want)
		}
	}
	if len(events) != 0 {
		t.Errorf("%d events too many", len(events))
	}
}

func TestReport_threatBehindACachedAlias(t *testing.T) {
	up := records(t, "a.shop.example. 60 IN CNAME c.evil.example.", "c.evil.example. 60 IN A 192.0.2.1")
	events, report := reportTo()
	s := newTestServer(up, matcher{
		"c.evil.example": {Blocked: true, Class: filter.Threat, ListID: 7, Rule: "evil.example"},
	}, report)
	for _, cached := range []bool{false, true} {
		ask(s, query("a.shop.example."))
		want := event.Event{
			Client: netip.MustParseAddr("192.168.1.20"), Name: "a.shop.example", Qtype: dns.TypeA,
			Result: event.ThreatBlocked, Cached: cached, Upstream: !cached, ListID: 7, Rule: "evil.example",
		}
		if got := nextEvent(t, events); got != want {
			t.Errorf("event = %+v, want %+v", got, want)
		}
	}
	if up.calls != 1 {
		t.Errorf("upstream calls = %d, want 1", up.calls)
	}
}

func TestReport_aliasChain(t *testing.T) {
	ads := func(id int64, rule string) filter.Verdict {
		return filter.Verdict{Blocked: true, Class: filter.Nuisance, ListID: id, Rule: rule}
	}
	m := matcher{
		"ads.example":    ads(3, "ads.example"),
		"more.example":   ads(5, "more.example"),
		"c.evil.example": {Blocked: true, Class: filter.Threat, ListID: 7, Rule: "evil.example"},
	}
	for _, tc := range []struct {
		name, second string
		want         event.Event
	}{
		{"threat behind an ad", "c.evil.example.", event.Event{Result: event.ThreatBlocked, ListID: 7, Rule: "evil.example"}},
		{"two ads", "more.example.", event.Event{Result: event.Blocked, ListID: 3, Rule: "ads.example"}},
	} {
		events, report := reportTo()
		s := newTestServer(records(t, "a.shop.example. 60 IN CNAME ads.example.", "ads.example. 60 IN CNAME "+tc.second,
			tc.second+" 60 IN A 192.0.2.1"), m, report)
		ask(s, query("a.shop.example."))
		tc.want.Client, tc.want.Name, tc.want.Qtype = netip.MustParseAddr("192.168.1.20"), "a.shop.example", dns.TypeA
		tc.want.Upstream = true
		if got := nextEvent(t, events); got != tc.want {
			t.Errorf("%s = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestReport_failure(t *testing.T) {
	events, report := reportTo()
	ask(newTestServer(&fake{fn: broken}, nil, report), query("a.example."))
	got := nextEvent(t, events)
	if got.Result != event.Allowed || got.Rcode != dns.RcodeServerFailure || !got.Upstream || got.Cached {
		t.Errorf("event = %+v", got)
	}
}

// Where the answer came from: an upstream, the cache, or neither.
func TestReport_source(t *testing.T) {
	const upstream, cache, here = "upstream", "cache", "here"
	events, report := reportTo()
	s := newTestServer(records(t, "x.example. 60 IN A 192.0.2.1"), matcher{
		"ads.example": {Blocked: true, Class: filter.Nuisance},
	}, report, func(o *Options) {
		o.Local = Local{Domains: []string{"home.arpa"}, Upstream: records(t, "x.example. 60 IN A 192.0.2.2")}
	})
	s.SetRewrites([]Rewrite{{"own.example", "192.168.1.5"}, {"alias.example", "target.example"}})
	check := func(name, want string) {
		t.Helper()
		ask(s, query(name))
		e, got := nextEvent(t, events), here
		switch {
		case e.Cached && e.Upstream:
			got = "both"
		case e.Cached:
			got = cache
		case e.Upstream:
			got = upstream
		}
		if got != want {
			t.Errorf("%s came from %s, want %s", name, got, want)
		}
	}
	check("a.example.", upstream)
	check("a.example.", cache)
	check("nas.home.arpa.", upstream)
	check("nas.home.arpa.", cache)
	check("ads.example.", here)
	check("own.example.", here)
	check("alias.example.", upstream)
	check("alias.example.", cache)
	s.SetPause(time.Now().Add(time.Hour))
	check("ads.example.", upstream)
	check("ads.example.", cache)
}

// Whoever is not to be reported asks first, a served client after: its event comes first only if theirs is missing.
func TestCheck_answeredHereAndNotReported(t *testing.T) {
	up := &fake{fn: reply(dns.RcodeSuccess)}
	events, report := reportTo()
	var asked []redirect.Query
	s := newTestServer(up, nil, report, func(o *Options) {
		o.Check = func(q redirect.Query) bool {
			asked = append(asked, q)
			return q.Name == "check.example"
		}
	})
	q := query("Check.example.")
	if m := ask(s, q); m.Rcode != dns.RcodeNameError {
		t.Errorf("answer = %v", m)
	}
	r := &recorder{addr: udp("2001:db8::9")}
	if s.ServeDNS(r, q); r.msg.Rcode != dns.RcodeRefused {
		t.Errorf("answer to a client not served = %v", r.msg)
	}
	if up.calls != 0 || s.Stats().Queries != 0 {
		t.Errorf("%d upstream calls, %d queries counted", up.calls, s.Stats().Queries)
	}
	want := redirect.Query{
		Name: "check.example", Qtype: dns.TypeA, ID: q.Id, Client: netip.MustParseAddr("192.168.1.20"), Served: true,
	}
	refused := want
	refused.Client, refused.Served = netip.MustParseAddr("2001:db8::9"), false
	if !slices.Equal(asked, []redirect.Query{want, refused}) {
		t.Errorf("asked = %+v, want %+v and %+v", asked, want, refused)
	}
	ask(s, query("other.example."))
	if got := nextEvent(t, events); got.Name != "other.example" { // the check's own would have come first
		t.Errorf("event = %+v", got)
	}
}

func TestReport_onlyServedClients(t *testing.T) {
	up := &fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{rr(t, "lists.example. 60 IN A 192.0.2.1")}
		}
		return m, nil
	}}
	events, report := reportTo()
	s := newTestServer(serial(up), nil, report)
	s.ServeDNS(&recorder{addr: udp("203.0.113.9")}, query("refused.example."))
	if _, err := s.Resolver().LookupHost(waittest.Context(t), "lists.example."); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"::ffff:192.168.1.2": "192.168.1.2", "fe80::1%en0": "fe80::1"} {
		s.ServeDNS(&recorder{addr: udp(in)}, query("a.example."))
		if got := nextEvent(t, events); got.Name != "a.example" || got.Client != netip.MustParseAddr(want) {
			t.Errorf("event = %+v, want one of %s", got, want)
		}
	}
}

func TestLocalNames(t *testing.T) {
	const ptr = "20.1.168.192.in-addr.arpa."
	up := records(t)
	s := newTestServer(up, nil)
	if m := ask(s, new(dns.Msg).SetQuestion(ptr, dns.TypePTR)); m.Rcode != dns.RcodeNameError {
		t.Errorf("private reverse without a local upstream = %v", m)
	}
	local := records(t)
	s = newTestServer(up, matcher{"nas.home.arpa": {Blocked: true}}, func(o *Options) {
		o.Local = Local{Domains: []string{"home.arpa"}, Upstream: local}
	})
	ask(s, new(dns.Msg).SetQuestion(ptr, dns.TypePTR))
	ask(s, query("nas.home.arpa."))
	if local.calls != 2 || up.calls != 0 {
		t.Errorf("calls local, upstream = %d, %d, want 2, 0", local.calls, up.calls)
	}
	ask(s, query("nothome.arpa."))
	if up.calls != 1 {
		t.Error("nothome.arpa is not below home.arpa")
	}
}

func TestLocalNames_ownBlocks(t *testing.T) {
	const kid, adult = "192.168.1.20", "192.168.1.21"
	own := filter.Verdict{Blocked: true, Rule: "tv.home.arpa", Source: "block"}
	local := records(t, "tv.home.arpa. 60 IN A 192.168.1.9")
	events, report := reportTo()
	s := newTestServer(records(t), nil, report, func(o *Options) {
		o.Local = Local{Domains: []string{"home.arpa"}, Upstream: local}
		o.Matcher = policies{7: {
			"tv.home.arpa": own,
			"both.home.arpa": {
				Blocked: true, Class: filter.Threat, Rule: "home.arpa", Source: "https://list.example", ListID: 2,
				OwnBlock: "both.home.arpa",
			},
			"nas.home.arpa": {Blocked: true, Class: filter.Threat, Source: "https://list.example"},
		}}
		o.Policy = func(client netip.Addr) int64 { return map[string]int64{kid: 7, adult: 8}[client.String()] }
	})
	check := func(what, client, name, answer string, want event.Event) {
		t.Helper()
		r := &recorder{addr: udp(client)}
		s.ServeDNS(r, query(name))
		wantAnswer(t, what, r.msg, answer)
		got := nextEvent(t, events)
		if got.Result != want.Result || got.Passed != want.Passed || got.Rule != want.Rule {
			t.Errorf("%s: event = %+v, want %+v", what, got, want)
		}
	}
	check("blocked", kid, "tv.home.arpa.", "0.0.0.0 10", event.Event{Result: event.Blocked, Rule: own.Rule})
	check("on a threat list too", kid, "both.home.arpa.", "0.0.0.0 10",
		event.Event{Result: event.Blocked, Rule: "both.home.arpa"})
	if local.calls != 0 {
		t.Error("the local upstream was asked for a blocked name")
	}
	check("another policy", adult, "tv.home.arpa.", "192.168.1.9 60", event.Event{Result: event.Allowed})
	check("on a list", kid, "nas.home.arpa.", "192.168.1.9 60", event.Event{Result: event.Allowed})
	s.SetPause(time.Now().Add(time.Hour))
	check("paused", kid, "tv.home.arpa.", "192.168.1.9 10",
		event.Event{Result: event.Allowed, Passed: event.Blocked, Rule: own.Rule})
}

func TestLocalNames_proxyDiscovery(t *testing.T) {
	local := records(t, "wpad.home.arpa. 60 IN A 192.168.1.66")
	m := matcher{}
	s := newTestServer(records(t), m, func(o *Options) {
		o.Local = Local{Domains: []string{"home.arpa"}, Upstream: local}
	})
	refused := func(what string) {
		t.Helper()
		for _, name := range []string{
			"wpad.home.arpa.", "WPAD.home.arpa.", "a.wpad.home.arpa.", "wpad.iot.home.arpa.",
		} {
			if got := ask(s, query(name)); got.Rcode != dns.RcodeNameError || len(got.Answer) != 0 {
				t.Errorf("%s: %s = %v, want NXDOMAIN", what, name, got)
			}
		}
	}
	refused("by default")
	m["wpad.home.arpa"] = filter.Verdict{Allowed: true, Source: "https://list.example"}
	refused("a list's exception")
	m["wpad.home.arpa"] = filter.Verdict{Blocked: true, Source: "block"}
	s.SetPause(time.Now().Add(time.Hour))
	refused("the owner's block, paused")
	s.SetPause(time.Time{})
	m["wpad.home.arpa"] = filter.Verdict{Allowed: true, Rule: "home.arpa", Source: "allow"}
	refused("the owner's allow of the whole home")
	if local.calls != 0 {
		t.Errorf("the local upstream was asked %d times", local.calls)
	}
	m["wpad.home.arpa"] = filter.Verdict{Allowed: true, Rule: "wpad.home.arpa", Source: "allow"}
	wantAnswer(t, "the owner's allow", ask(s, query("wpad.home.arpa.")), "192.168.1.66 60")
	delete(m, "wpad.home.arpa")
	s.SetRewrites([]Rewrite{{"wpad.home.arpa", "192.168.1.5"}})
	wantAnswer(t, "the owner's rewrite", ask(s, query("wpad.home.arpa.")), "192.168.1.5 10")
	ask(s, query("wpad2.home.arpa."))
	if local.calls != 2 {
		t.Errorf("the local upstream was asked %d times, want also for wpad2", local.calls)
	}
}

func TestAnsweredHere(t *testing.T) {
	up := records(t)
	s := newTestServer(up, nil)
	chaos := query("version.bind.")
	chaos.Question[0].Qclass = dns.ClassCHAOS
	notify := query("a.example.")
	notify.Opcode = dns.OpcodeNotify
	for name, tc := range map[string]struct {
		q    *dns.Msg
		want int
	}{
		"any":       {new(dns.Msg).SetQuestion("a.example.", dns.TypeANY), dns.RcodeNotImplemented},
		"transfer":  {new(dns.Msg).SetQuestion("a.example.", dns.TypeAXFR), dns.RcodeNotImplemented},
		"class":     {chaos, dns.RcodeNotImplemented},
		"opcode":    {notify, dns.RcodeNotImplemented},
		"empty":     {new(dns.Msg), dns.RcodeFormatError},
		"canary":    {query("use-application-dns.net."), dns.RcodeNameError},
		"discovery": {new(dns.Msg).SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB), dns.RcodeSuccess},
	} {
		if m := ask(s, tc.q); m.Rcode != tc.want || len(m.Answer) != 0 {
			t.Errorf("%s = %v, want rcode %d", name, m, tc.want)
		}
	}
	if up.calls != 0 {
		t.Errorf("upstream calls = %d", up.calls)
	}
}

func TestClients(t *testing.T) {
	s := newTestServer(records(t), nil, func(o *Options) {
		o.Clients = []netip.Prefix{netip.MustParsePrefix("2001:db8::/56")}
	})
	for ip, want := range map[string]int{
		"127.0.0.1": dns.RcodeSuccess, "10.0.0.5": dns.RcodeSuccess, "::ffff:192.168.1.2": dns.RcodeSuccess,
		"fe80::1%en0": dns.RcodeSuccess, "fd00::1": dns.RcodeSuccess, "2001:db8::7": dns.RcodeSuccess,
		"203.0.113.9": dns.RcodeRefused, "2001:db8:1::7": dns.RcodeRefused,
	} {
		r := &recorder{addr: udp(ip)}
		s.ServeDNS(r, query("a.example."))
		if r.msg.Rcode != want {
			t.Errorf("%s = %s, want %s", ip, dns.RcodeToString[r.msg.Rcode], dns.RcodeToString[want])
		}
	}
	if got := s.Stats().Queries; got != 6 {
		t.Errorf("queries = %d, want the served 6", got)
	}
}

func TestNoUpstream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &fake{fn: broken}
		s := newTestServer(up, nil)
		if !s.Stats().LastFailed.IsZero() {
			t.Error("a failure before the first query")
		}
		failedAt := time.Now()
		if m := ask(s, query("a.example.")); m.Rcode != dns.RcodeServerFailure {
			t.Errorf("answer = %v", m)
		}
		time.Sleep(time.Minute)
		up.fn = reply(dns.RcodeSuccess)
		ask(s, query("a.example."))
		if st := s.Stats(); st.Failed != 1 || !st.LastFailed.Equal(failedAt) {
			t.Errorf("stats = %+v, want one failure at %v", st, failedAt)
		}
	})
}

// silent never answers: a call lasts until its context ends.
type silent struct {
	asked chan silentCall // gets every call when it begins
}

type silentCall struct {
	name  string
	until time.Time // the deadline of its context
}

func newSilent() *silent {
	return &silent{asked: make(chan silentCall, 100)} // more than any test asks
}

func (*silent) String() string  { return "silent" }
func (*silent) Address() string { return "silent" }
func (*silent) Encrypted() bool { return false }

func (u *silent) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	until, _ := ctx.Deadline()
	u.asked <- silentCall{q.Question[0].Name, until}
	<-ctx.Done()
	return nil, ctx.Err()
}

// The time before an upstream is asked counts too, and a rewrite or a redirect gets no budget of its own. The upstreams
// have theirs from the moment the first one is asked: others may wait for the answer, and the cache wants it.
func TestQueryTimeout_countsFromTheArrival(t *testing.T) {
	const before = 1500 * time.Millisecond
	for name, asked := range map[string]string{
		"a.example.":          "a.example.",
		"mine.example.":       "target.example.",
		"www.search.example.": "safe.search.example.",
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				up := newSilent()
				s := withKids(newTestServer(up, nil, func(o *Options) {
					o.Upstreams = []Upstream{up, up, up}
					o.Policy = func(netip.Addr) int64 {
						time.Sleep(before)
						return filter.DefaultPolicy
					}
				}))
				s.SetRewrites([]Rewrite{{"mine.example", "target.example"}})
				arrived := time.Now()
				if m := ask(s, query(name)); m.Rcode != dns.RcodeServerFailure {
					t.Errorf("answer = %v", m)
				}
				if took := time.Since(arrived); took != queryTimeout {
					t.Errorf("answered after %v, want %v", took, queryTimeout)
				}
				s.background.wg.Wait()
				if took := time.Since(arrived); took != before+queryTimeout {
					t.Errorf("the upstreams had until %v, want %v", took, before+queryTimeout)
				}
				if st := s.Stats(); st.Failed != 1 {
					t.Errorf("stats = %+v, want one failed query", st)
				}
				close(up.asked)
				var got []silentCall
				for c := range up.asked {
					got = append(got, c)
				}
				want := []silentCall{
					{asked, arrived.Add(before + attemptTimeout)}, {asked, arrived.Add(before + 2*attemptTimeout)},
					{asked, arrived.Add(before + queryTimeout)}, // what is left, less than attemptTimeout
				}
				if !slices.EqualFunc(got, want, func(a, b silentCall) bool {
					return a.name == b.name && a.until.Equal(b.until)
				}) {
					t.Errorf("calls = %v, want %v", got, want)
				}
			})
		})
	}
}

// It is the query that ends: the upstream's answer still fills the cache.
func TestResolver_endsWithItsDialContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &numbered{}
		up.hold()
		s := newTestServer(up, nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		conn, err := s.Resolver().Dial(ctx, "udp", "")
		if err != nil {
			t.Fatal(err)
		}
		c := &dns.Conn{Conn: conn}
		defer func() { _ = c.Close() }()
		time.Sleep(2 * queryTimeout) // the budget is the query's, not the connection's
		sent := time.Now()
		if err := c.WriteMsg(query("a.example.")); err != nil {
			t.Fatal(err)
		}
		waittest.Recv(t, "the upstream to be asked", up.asked)
		synctest.Wait()
		if st := s.Stats(); st.Failed != 0 {
			t.Fatalf("stats = %+v, the query is over before its context", st)
		}
		cancel()
		if m, err := c.ReadMsg(); err != nil || m.Rcode != dns.RcodeServerFailure {
			t.Errorf("answer = %v, %v", m, err)
		}
		if took := time.Since(sent); took != 0 {
			t.Errorf("answered %v after the query, want it at once", took)
		}
		close(up.gate)
		synctest.Wait()
		wantAnswer(t, "the next one", ask(s, query("a.example.")), "192.0.2.1 60")
		if n := up.calls.Load(); n != 1 {
			t.Errorf("%d upstream calls, want the one that went on", n)
		}
	})
}

func TestStats_failedLately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &fake{fn: broken}
		s := newTestServer(up, nil)
		want := func(lately, total uint64) {
			t.Helper()
			if st := s.Stats(); st.FailedLately != lately || st.Failed != total {
				t.Errorf("stats = %+v, want %d of %d failures lately", st, lately, total)
			}
		}
		want(0, 0)
		ask(s, query("a.example."))
		ask(s, query("a.example."))
		time.Sleep(failedWindow / 2)
		ask(s, query("a.example."))
		want(3, 3)
		time.Sleep(failedWindow / 2)
		want(1, 3)
		// Long after, in the same place of the ring as the last one.
		time.Sleep(100*failedWindow + failedWindow/2)
		want(0, 3)
		ask(s, query("a.example."))
		want(1, 4)
	})
}

// A router that is away is no gap in the protection.
func TestStats_localFailuresDoNotCount(t *testing.T) {
	local := &fake{fn: broken}
	s := newTestServer(records(t), nil, func(o *Options) {
		o.Local = Local{Domains: []string{"home.arpa"}, Upstream: local}
	})
	if m := ask(s, query("nas.home.arpa.")); m.Rcode != dns.RcodeServerFailure || local.calls == 0 {
		t.Fatalf("answer = %v after %d calls, want the local upstream's failure", m, local.calls)
	}
	if st := s.Stats(); st != (Stats{Queries: 1, CacheSize: 100}) {
		t.Errorf("stats = %+v, want no failure", st)
	}
}

func TestExtendedRcodeBecomesServfail(t *testing.T) {
	s := newTestServer(&fake{fn: reply(dns.RcodeBadVers)}, nil)
	if m := ask(s, query("a.example.")); m.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode = %d", m.Rcode)
	}
}

func TestRun_truncatesUDPAndAnswersInFullOverTCP(t *testing.T) {
	var big []string
	for i := range 100 {
		big = append(big, fmt.Sprintf("a.example. 60 IN A 192.0.2.%d", i))
	}
	s := newTestServer(records(t, big...), nil)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, Sockets{UDP: []net.PacketConn{pc}, TCP: []net.Listener{l}}) }()

	exchange := func(network, addr string) *dns.Msg {
		c := &dns.Client{Net: network, Timeout: waittest.HangGuard}
		m, _, err := c.Exchange(query("a.example."), addr)
		if err != nil {
			t.Fatal(err)
		}
		m.Compress = true // Len as it was on the wire
		return m
	}
	if m := exchange("udp", pc.LocalAddr().String()); !m.Truncated || m.Len() > dns.MinMsgSize {
		t.Errorf("udp: truncated %v, %d bytes", m.Truncated, m.Len())
	}
	if m := exchange("tcp", l.Addr().String()); m.Truncated || len(m.Answer) != 100 {
		t.Errorf("tcp: truncated %v, %d records", m.Truncated, len(m.Answer))
	}
	cancel()
	if err := waittest.Recv(t, "Run to return", done); err != nil {
		t.Errorf("Run = %v after its context ended", err)
	}
}

func TestRun_reportsADeadSocket(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	sk := Sockets{UDP: []net.PacketConn{pc}, TCP: []net.Listener{l}}
	if err := newTestServer(records(t), nil).Run(t.Context(), sk); err == nil {
		t.Error("no error")
	}
}

func TestRun_answersOnEveryAddress(t *testing.T) {
	sk, err := Listen(t.Context(), []string{"127.0.0.1:0", "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer(records(t, "a.example. 60 IN A 192.0.2.1"), nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, sk) }()

	var addrs []net.Addr
	for i := range sk.UDP {
		addrs = append(addrs, sk.UDP[i].LocalAddr(), sk.TCP[i].Addr())
	}
	if len(addrs) != 4 {
		t.Fatalf("sockets = %v, want UDP and TCP on both", addrs)
	}
	for _, a := range addrs {
		c := &dns.Client{Net: a.Network(), Timeout: waittest.HangGuard}
		if m, _, err := c.Exchange(query("a.example."), a.String()); err != nil || len(m.Answer) != 1 {
			t.Errorf("%s %s: %v, %v", a.Network(), a, m, err)
		}
	}
	cancel()
	if err := waittest.Recv(t, "Run to return", done); err != nil {
		t.Errorf("Run = %v", err)
	}
	for i := range sk.UDP {
		if err := sk.UDP[i].Close(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("udp socket %d left open: %v", i, err)
		}
		if err := sk.TCP[i].Close(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("tcp socket %d left open: %v", i, err)
		}
	}
}

func TestListen_leavesNothingOpen(t *testing.T) {
	taken, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	attempt := func() error {
		free, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		addr := free.LocalAddr().String()
		_ = free.Close()
		_, err = Listen(t.Context(), []string{addr, taken.LocalAddr().String()})
		if err == nil || !strings.Contains(err.Error(), taken.LocalAddr().String()) {
			return fmt.Errorf("want an error naming the taken address, got %w", err)
		}
		again, err := net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("the first address is still held: %w", err)
		}
		return again.Close()
	}
	// Another process may grab the free port in between; a socket left open fails every time.
	for range 10 {
		if err = attempt(); err == nil {
			return
		}
	}
	t.Error(err)
}

package dnsproxy

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
)

// kids has a safe search for one engine, and blocks another one.
var kids = SafeSearch{
	Redirect: map[string]string{"www.search.example": "safe.search.example"},
	Block:    []string{"engine.example"},
}

// searchWorld is an upstream that knows the engines: the safe name has an address and an IPv6 one, all other names the
// unsafe one of both, and data of every other type. Its TTLs are longer than ours.
func searchWorld(t *testing.T, change ...func(q dns.Question, m *dns.Msg) error) *fake {
	return &fake{fn: func(req *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(req)
		m.AuthenticatedData = true
		q := req.Question[0]
		a, aaaa := "192.0.2.66", "2001:db8::66"
		if q.Name == "safe.search.example." {
			a, aaaa = "192.0.2.1", "2001:db8::1"
		}
		if data, ok := map[uint16]string{
			dns.TypeA: "A " + a, dns.TypeAAAA: "AAAA " + aaaa, dns.TypeMX: "MX 10 mail.example.", dns.TypeTXT: `TXT "x"`,
			dns.TypeHTTPS: "HTTPS 1 . ipv4hint=" + a, dns.TypeSVCB: "SVCB 1 . ipv4hint=" + a,
		}[q.Qtype]; ok {
			m.Answer = []dns.RR{rr(t, q.Name+" 60 IN "+data)}
		}
		for _, c := range change {
			if err := c(q, m); err != nil {
				return nil, err
			}
		}
		return m, nil
	}}
}

// withKids gives the default policy the Safe Search of kids.
func withKids(s *Server) *Server {
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: kids})
	return s
}

// plainly lists the records of m as "name type data".
func plainly(m *dns.Msg) string {
	var out []string
	for _, r := range m.Answer {
		h := r.Header()
		out = append(out, h.Name+" "+dns.TypeToString[h.Rrtype]+" "+strings.TrimPrefix(r.String(), h.String()))
	}
	return strings.Join(out, ", ")
}

const (
	safeA      = "www.search.example. CNAME safe.search.example., safe.search.example. A 192.0.2.1"
	safeAAAA   = "www.search.example. CNAME safe.search.example., safe.search.example. AAAA 2001:db8::1"
	unsafeA    = "www.search.example. A 192.0.2.66"
	unsafeAAAA = "www.search.example. AAAA 2001:db8::66"
)

func TestSafeSearch_onlyItsPolicy(t *testing.T) {
	const kid, adult = "192.168.1.20", "192.168.1.21"
	up := searchWorld(t)
	s := newTestServer(up, nil, func(o *Options) {
		o.Policy = func(client netip.Addr) int64 { return map[string]int64{kid: 7, adult: 8}[client.String()] }
	})
	s.SetSafeSearch(map[int64]SafeSearch{7: kids, 8: {}})
	for _, order := range [][]string{{kid, adult}, {adult, kid}} { // whoever comes first fills the cache
		s.ClearCache()
		before := up.calls
		for range 2 { // the second time from the cache
			for _, client := range order {
				for qtype, want := range map[uint16]map[string]string{
					dns.TypeA:    {kid: safeA, adult: unsafeA},
					dns.TypeAAAA: {kid: safeAAAA, adult: unsafeAAAA},
				} {
					r := &recorder{addr: udp(client)}
					s.ServeDNS(r, new(dns.Msg).SetQuestion("www.search.example.", qtype))
					if got := plainly(r.msg); got != want[client] || r.msg.Rcode != dns.RcodeSuccess {
						t.Errorf("%s for %s = %q, want %q", dns.TypeToString[qtype], client, got, want[client])
					}
					if client != kid {
						continue
					}
					if ttl := r.msg.Answer[0].Header().Ttl; ttl != rewriteTTL {
						t.Errorf("TTL of the CNAME = %d", ttl)
					}
					if r.msg.AuthenticatedData {
						t.Error("our own answer claims to be signed")
					}
				}
			}
		}
		if got := up.calls - before; got != 4 {
			t.Errorf("%d upstream calls, want one per name and type", got)
		}
	}
}

func TestSafeSearch_answers(t *testing.T) {
	up := searchWorld(t)
	s := withKids(newTestServer(up, matcher{
		"allowed.engine.example": {Allowed: true, Source: "allow", Rule: "allowed.engine.example"},
		"list.engine.example":    {Allowed: true, Class: filter.Allow, Source: "https://lists.example/allow"},
		"ads.engine.example":     {Allowed: true, Class: filter.Ads, Source: "https://lists.example/ads"},
	}))
	for _, tc := range []struct {
		name  string
		qtype uint16
		want  string
		calls int // of the upstream
	}{
		{"WWW.Search.example.", dns.TypeA, strings.Replace(safeA, "www.search", "WWW.Search", 1), 1},
		{"www.search.example.", dns.TypeHTTPS, "", 0},
		{"www.search.example.", dns.TypeSVCB, "", 0},
		{"www.search.example.", dns.TypeMX, "", 0},
		{"www.search.example.", dns.TypeTXT, "", 0},
		{"x.www.search.example.", dns.TypeA, "x.www.search.example. A 192.0.2.66", 1},
		{"search.example.", dns.TypeA, "search.example. A 192.0.2.66", 1},
		{"safe.search.example.", dns.TypeA, "safe.search.example. A 192.0.2.1", 1},
		{"engine.example.", dns.TypeA, "engine.example. A 0.0.0.0", 0},
		{"engine.example.", dns.TypeAAAA, "engine.example. AAAA ::", 0},
		{"engine.example.", dns.TypeHTTPS, "", 0},
		{"a.b.engine.example.", dns.TypeA, "a.b.engine.example. A 0.0.0.0", 0},
		{"notengine.example.", dns.TypeA, "notengine.example. A 192.0.2.66", 1},
		{"allowed.engine.example.", dns.TypeA, "allowed.engine.example. A 192.0.2.66", 1},
		{"list.engine.example.", dns.TypeA, "list.engine.example. A 0.0.0.0", 0},
		{"ads.engine.example.", dns.TypeA, "ads.engine.example. A 0.0.0.0", 0},
	} {
		s.ClearCache()
		before := up.calls
		m := ask(s, new(dns.Msg).SetQuestion(tc.name, tc.qtype))
		if got := plainly(m); got != tc.want || m.Rcode != dns.RcodeSuccess {
			t.Errorf("%s %s = %q (%d), want %q", tc.name, dns.TypeToString[tc.qtype], got, m.Rcode, tc.want)
		}
		if got := up.calls - before; got != tc.calls {
			t.Errorf("%s %s: %d upstream calls, want %d", tc.name, dns.TypeToString[tc.qtype], got, tc.calls)
		}
	}
	if st := s.Stats(); st.Blocked != 6 {
		t.Errorf("stats = %+v, want the 6 blocked", st)
	}
}

// The real IPv6 address of the name would lead past the safe search.
func TestSafeSearch_targetWithoutIPv6(t *testing.T) {
	s := withKids(newTestServer(searchWorld(t, func(q dns.Question, m *dns.Msg) error {
		if q.Name == "safe.search.example." && q.Qtype == dns.TypeAAAA {
			m.Answer = nil
		}
		return nil
	}), nil))
	m := ask(s, new(dns.Msg).SetQuestion("www.search.example.", dns.TypeAAAA))
	if got := plainly(m); got != "www.search.example. CNAME safe.search.example." || m.Rcode != dns.RcodeSuccess {
		t.Errorf("answer = %q (%d), want the CNAME alone", got, m.Rcode)
	}
}

// Every row of what the query log and the incidents get to see.
func TestSafeSearch_reports(t *testing.T) {
	const (
		name, engine = "www.search.example", "a.engine.example"
		target       = "safe.search.example"
		blocked      = " A 0.0.0.0"
	)
	safeAddr, unsafeAddr := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.66")
	threat := filter.Verdict{Blocked: true, Class: filter.Threat, ListID: 4, Rule: "evil.example"}
	other := filter.Verdict{Blocked: true, Class: filter.Threat, ListID: 5, Rule: "other.example"}
	ads := filter.Verdict{Blocked: true, Class: filter.Ads, ListID: 3, Rule: "ads.example"}
	own := filter.Verdict{Blocked: true, Rule: "search.example", Source: "block"}
	const chained = "www.search.example. CNAME safe.search.example., safe.search.example. CNAME edge.example., " +
		"edge.example. A 192.0.2.1"
	for _, tc := range []struct {
		title  string
		ask    string
		filter matcher
		chain  bool // the target is itself an alias, of edge.example
		paused bool
		want   event.Event
		answer string
	}{
		{
			title: "redirected", ask: name,
			want:   event.Event{Result: event.Allowed, SafeSearch: true, Upstream: true, Answer: safeAddr},
			answer: safeA,
		},
		{
			title: "redirected in a pause", ask: name, paused: true,
			want:   event.Event{Result: event.Allowed, SafeSearch: true, Upstream: true, Answer: safeAddr},
			answer: safeA,
		},
		{
			title: "own block of the name", ask: name, filter: matcher{name: own},
			want:   event.Event{Result: event.AdBlocked, Rule: "search.example"},
			answer: name + "." + blocked,
		},
		{
			title: "own block of the name in a pause", ask: name, filter: matcher{name: own}, paused: true,
			want: event.Event{
				Result: event.Allowed, Passed: event.AdBlocked, SafeSearch: true, Upstream: true, Answer: safeAddr,
				Rule: "search.example",
			},
			answer: safeA,
		},
		{
			title: "threat list on the name", ask: name, filter: matcher{name: threat},
			want:   event.Event{Result: event.ThreatBlocked, ListID: 4, Rule: "evil.example"},
			answer: name + "." + blocked,
		},
		{
			title: "threat list on the name in a pause", ask: name, filter: matcher{name: threat}, paused: true,
			want: event.Event{
				Result: event.Allowed, Passed: event.ThreatBlocked, SafeSearch: true, Upstream: true, Answer: safeAddr,
				ListID: 4, Rule: "evil.example",
			},
			answer: safeA,
		},
		{
			title: "own allow of the name", ask: name, filter: matcher{name: {Allowed: true, Source: "allow", Rule: name}},
			want:   event.Event{Result: event.Allowed, SafeSearch: true, Upstream: true, Answer: safeAddr},
			answer: safeA,
		},
		{
			title: "engine", ask: engine,
			want:   event.Event{Result: event.AdBlocked, SafeSearch: true, Rule: "engine.example"},
			answer: engine + "." + blocked,
		},
		{
			title: "engine in a pause", ask: engine, paused: true,
			want: event.Event{
				Result: event.Allowed, Passed: event.AdBlocked, Upstream: true, Answer: unsafeAddr, Rule: "engine.example",
			},
			answer: engine + ". A 192.0.2.66",
		},
		{
			title: "threat list on an engine", ask: engine, filter: matcher{engine: threat},
			want:   event.Event{Result: event.ThreatBlocked, ListID: 4, Rule: "evil.example"},
			answer: engine + "." + blocked,
		},
		{
			title: "threat list on an engine in a pause", ask: engine, filter: matcher{engine: threat}, paused: true,
			want: event.Event{
				Result: event.Allowed, Passed: event.ThreatBlocked, Upstream: true, Answer: unsafeAddr, ListID: 4,
				Rule: "evil.example",
			},
			answer: engine + ". A 192.0.2.66",
		},
		{
			title: "own allow of an engine", ask: engine,
			filter: matcher{engine: {Allowed: true, Source: "allow", Rule: "engine.example"}},
			want:   event.Event{Result: event.Allowed, Upstream: true, Answer: unsafeAddr},
			answer: engine + ". A 192.0.2.66",
		},
		{
			title: "threat list on the target", ask: name, filter: matcher{target: threat},
			want:   event.Event{Result: event.ThreatBlocked, ListID: 4, Rule: "evil.example"},
			answer: name + "." + blocked,
		},
		{
			title: "threat list on the target in a pause", ask: name, filter: matcher{target: threat}, paused: true,
			want: event.Event{
				Result: event.Allowed, Passed: event.ThreatBlocked, Upstream: true, Answer: safeAddr, ListID: 4,
				Rule: "evil.example",
			},
			answer: safeA,
		},
		{
			title: "threat behind the target", ask: name, filter: matcher{"edge.example": threat}, chain: true,
			want:   event.Event{Result: event.ThreatBlocked, Upstream: true, ListID: 4, Rule: "evil.example"},
			answer: name + "." + blocked,
		},
		{
			title: "threat behind the target in a pause", ask: name, filter: matcher{"edge.example": threat}, chain: true,
			paused: true,
			want: event.Event{
				Result: event.Allowed, Passed: event.ThreatBlocked, Upstream: true, Answer: safeAddr, ListID: 4,
				Rule: "evil.example",
			},
			answer: chained,
		},
		{
			title: "ad's name and a threat behind the target in a pause", ask: name,
			filter: matcher{name: ads, "edge.example": threat}, chain: true, paused: true,
			want: event.Event{
				Result: event.Allowed, Passed: event.ThreatBlocked, Upstream: true, Answer: safeAddr, ListID: 4,
				Rule: "evil.example",
			},
			answer: chained,
		},
		{
			title: "threat list on the name and on the target in a pause", ask: name,
			filter: matcher{name: threat, target: other}, paused: true,
			want: event.Event{
				Result: event.Allowed, Passed: event.ThreatBlocked, SafeSearch: true, Upstream: true, Answer: safeAddr,
				ListID: 4, Rule: "evil.example",
			},
			answer: safeA,
		},
		{
			title: "ads list on the target and behind it", ask: name, filter: matcher{target: ads, "edge.example": ads},
			chain:  true,
			want:   event.Event{Result: event.Allowed, SafeSearch: true, Upstream: true, Answer: safeAddr},
			answer: chained,
		},
	} {
		t.Run(tc.title, func(t *testing.T) {
			clock := newClock()
			events, report := reportTo()
			s := withKids(newTestServer(searchWorld(t, func(q dns.Question, m *dns.Msg) error {
				if tc.chain && q.Name == target+"." {
					m.Answer = []dns.RR{rr(t, target+". 60 IN CNAME edge.example."), rr(t, "edge.example. 60 IN A 192.0.2.1")}
				}
				return nil
			}), tc.filter, report, func(o *Options) { o.Now = clock.now }))
			if tc.paused {
				s.SetPause(clock.now().Add(time.Minute))
			}
			m := ask(s, query(tc.ask+"."))
			tc.want.Client, tc.want.Name, tc.want.Qtype = netip.MustParseAddr("192.168.1.20"), tc.ask, dns.TypeA
			if got := nextEvent(t, events); got != tc.want {
				t.Errorf("event = %+v, want %+v", got, tc.want)
			}
			if got := plainly(m); got != tc.answer {
				t.Errorf("answer = %q, want %q", got, tc.answer)
			}
			if tc.want.Passed != "" {
				for _, r := range m.Answer {
					if r.Header().Ttl > blockedTTL {
						t.Errorf("%v outlives the pause", r)
					}
				}
			}
			want := uint64(0)
			if tc.want.Result != event.Allowed {
				want = 1
			}
			if got := s.Stats().Blocked; got != want {
				t.Errorf("blocked = %d, want %d", got, want)
			}
		})
	}
}

func TestSafeSearch_reportsTheCache(t *testing.T) {
	events, report := reportTo()
	s := withKids(newTestServer(searchWorld(t), nil, report))
	for _, cached := range []bool{false, true} {
		ask(s, query("www.search.example."))
		if got := nextEvent(t, events); got.Cached != cached || got.Upstream == cached || !got.SafeSearch {
			t.Errorf("event = %+v, want cached %v", got, cached)
		}
	}
}

// Other types are answered here, also while a pause covers a block.
func TestSafeSearch_reportsOtherTypes(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	up := searchWorld(t)
	s := withKids(newTestServer(up, matcher{
		"www.search.example": {Blocked: true, Class: filter.Threat, ListID: 4, Rule: "evil.example"},
	}, report, func(o *Options) { o.Now = clock.now }))
	s.SetPause(clock.now().Add(time.Minute))
	m := ask(s, new(dns.Msg).SetQuestion("www.search.example.", dns.TypeHTTPS))
	want := event.Event{
		Client: netip.MustParseAddr("192.168.1.20"), Name: "www.search.example", Qtype: dns.TypeHTTPS,
		Result: event.Allowed, Passed: event.ThreatBlocked, SafeSearch: true, ListID: 4, Rule: "evil.example",
	}
	if got := nextEvent(t, events); got != want {
		t.Errorf("event = %+v, want %+v", got, want)
	}
	if len(m.Answer) != 0 || up.calls != 0 {
		t.Errorf("answer = %v after %d upstream calls", m, up.calls)
	}
}

func TestSafeSearch_pause(t *testing.T) {
	const kid, sibling = "192.168.1.20", "192.168.1.21"
	clock := newClock()
	events, report := reportTo()
	s := newTestServer(searchWorld(t), nil, report, func(o *Options) {
		o.Now = clock.now
		o.Policy = func(client netip.Addr) int64 { return map[string]int64{kid: 7, sibling: 8}[client.String()] }
	})
	s.SetSafeSearch(map[int64]SafeSearch{7: kids, 8: kids})
	check := func(when, client string, result, passed event.Result) {
		t.Helper()
		r := &recorder{addr: udp(client)}
		s.ServeDNS(r, query("engine.example."))
		got := nextEvent(t, events)
		if got.Result != result || got.Passed != passed || got.SafeSearch != (passed == "") {
			t.Errorf("%s: engine for %s = %+v, want %q, passed %q", when, client, got, result, passed)
		}
		s.ServeDNS(r, query("www.search.example."))
		got = nextEvent(t, events)
		if got.Result != event.Allowed || got.Passed != "" || !got.SafeSearch || plainly(r.msg) != safeA {
			t.Errorf("%s: redirect for %s = %+v, %q", when, client, got, plainly(r.msg))
		}
	}
	check("no pause", kid, event.AdBlocked, "")
	s.SetPolicyPause(7, clock.now().Add(time.Minute))
	check("own pause", kid, event.Allowed, event.AdBlocked)
	check("the other policy's pause", sibling, event.AdBlocked, "")
	clock.add(time.Minute)
	check("own pause over", kid, event.AdBlocked, "")
	s.SetPause(clock.now().Add(time.Minute))
	check("global pause", kid, event.Allowed, event.AdBlocked)
	check("global pause", sibling, event.Allowed, event.AdBlocked)
	clock.add(time.Minute)
	check("global pause over", kid, event.AdBlocked, "")
}

// The owner's rewrite wins as a whole: its target gets no Safe Search either.
func TestSafeSearch_rewriteWins(t *testing.T) {
	events, report := reportTo()
	s := newTestServer(searchWorld(t), nil, report)
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: {
		Redirect: map[string]string{"www.search.example": "safe.search.example", "m.search.example": "safe.search.example"},
		Block:    []string{"engine.example"},
	}})
	s.SetRewrites([]Rewrite{
		{"www.search.example", "192.168.1.5"}, {"mine.example", "m.search.example"}, {"other.example", "engine.example"},
	})
	for name, want := range map[string]string{
		"www.search.example.": "www.search.example. A 192.168.1.5",
		"mine.example.":       "mine.example. CNAME m.search.example., m.search.example. A 192.0.2.66",
		"other.example.":      "other.example. CNAME engine.example., engine.example. A 192.0.2.66",
	} {
		if got := plainly(ask(s, query(name))); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
		if got := nextEvent(t, events); got.Result != event.Allowed || !got.Rewritten || got.SafeSearch {
			t.Errorf("%s = %+v, want rewritten only", name, got)
		}
	}
}

func TestSafeSearch_localNamesFirst(t *testing.T) {
	s := newTestServer(searchWorld(t), nil, func(o *Options) {
		o.Local = Local{Domains: []string{"home.arpa"}, Upstream: records(t, "nas.home.arpa. 60 IN A 192.168.1.5")}
	})
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: {Block: []string{"home.arpa"}}})
	if got := plainly(ask(s, query("nas.home.arpa."))); got != "nas.home.arpa. A 192.168.1.5" {
		t.Errorf("answer = %q", got)
	}
}

// Never the unsafe address, whatever keeps the safe one away.
func TestSafeSearch_targetFails(t *testing.T) {
	rcode := func(code int) func(*dns.Msg) error {
		return func(m *dns.Msg) error { m.Rcode, m.Answer = code, nil; return nil }
	}
	for name, fail := range map[string]func(*dns.Msg) error{
		"SERVFAIL": rcode(dns.RcodeServerFailure),
		"NXDOMAIN": rcode(dns.RcodeNameError),
		"error":    func(*dns.Msg) error { return errors.New("down") },
	} {
		t.Run(name, func(t *testing.T) {
			var log bytes.Buffer
			events, report := reportTo()
			s := withKids(newTestServer(searchWorld(t, func(q dns.Question, m *dns.Msg) error {
				if q.Name == "safe.search.example." {
					return fail(m)
				}
				return nil
			}), nil, report, func(o *Options) { o.Log = slog.New(slog.NewTextHandler(&log, nil)) }))
			for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
				m := ask(s, new(dns.Msg).SetQuestion("www.search.example.", qtype))
				if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
					t.Errorf("answer = %v", m)
				}
				want := event.Event{
					Client: netip.MustParseAddr("192.168.1.20"), Name: "www.search.example", Qtype: qtype,
					Result: event.Allowed, SafeSearch: true, Upstream: true, Rcode: dns.RcodeServerFailure,
				}
				if got := nextEvent(t, events); got != want {
					t.Errorf("event = %+v, want %+v", got, want)
				}
			}
			if got := log.String(); !strings.Contains(got, "level=WARN") || !strings.Contains(got, "name=safe.search.example") {
				t.Errorf("log = %q, want a warning that names the target", got)
			}
		})
	}
}

// The downloads of the lists must work whatever the default policy says.
func TestSafeSearch_notForTheResolver(t *testing.T) {
	up := searchWorld(t)
	// One upstream call at a time: the resolver asks for A and AAAA in parallel.
	s := withKids(newTestServer(serial(up), nil))
	for _, name := range []string{"www.search.example.", "engine.example."} {
		got, err := s.Resolver().LookupHost(waittest.Context(t), name)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, []string{"192.0.2.66", "2001:db8::66"}) {
			t.Errorf("%s = %v, %v, want the upstream's answer", name, got, err)
		}
	}
}

func TestSetSafeSearch(t *testing.T) {
	policy := int64(7)
	s := newTestServer(searchWorld(t), nil, func(o *Options) {
		o.Policy = func(netip.Addr) int64 { return policy }
	})
	check := func(when, want string) {
		t.Helper()
		if got := plainly(ask(s, query("www.search.example."))); got != want {
			t.Errorf("%s = %q, want %q", when, got, want)
		}
	}
	check("none set", unsafeA)
	s.SetSafeSearch(map[int64]SafeSearch{7: kids})
	check("own table", safeA)
	policy = 9
	check("unknown policy, no default table", unsafeA)
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: kids, 7: {}})
	check("unknown policy, the default's table", safeA)
	policy = 7
	check("own empty table", unsafeA)

	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: {}, 7: kids})
	check("own table again", safeA)
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: {}})
	check("policy removed", unsafeA)

	mine := SafeSearch{Redirect: map[string]string{"www.search.example": "safe.search.example"}}
	s.SetSafeSearch(map[int64]SafeSearch{7: mine})
	delete(mine.Redirect, "www.search.example")
	check("after the caller changed its map", safeA)
}

func TestLookupSafeSearch(t *testing.T) {
	// The filter's word does not count here.
	s := newTestServer(searchWorld(t), matcher{"engine.example": {Allowed: true, Source: "allow"}})
	if got := s.LookupSafeSearch(7, "engine.example"); got != (SafeSearchOutcome{}) {
		t.Errorf("without a table = %+v", got)
	}
	s.SetSafeSearch(map[int64]SafeSearch{
		filter.DefaultPolicy: {},
		7: {
			Redirect: map[string]string{"www.search.example": "safe.search.example", "in.engine.example": "safe.engine.example"},
			Block:    []string{"engine.example"},
		},
	})
	for _, tc := range []struct {
		policy int64
		name   string
		want   SafeSearchOutcome
	}{
		{7, "www.search.example", SafeSearchOutcome{Redirect: "safe.search.example"}},
		{7, "x.www.search.example", SafeSearchOutcome{}},
		{7, "search.example", SafeSearchOutcome{}},
		{7, "engine.example", SafeSearchOutcome{Block: "engine.example"}},
		{7, "a.b.engine.example", SafeSearchOutcome{Block: "engine.example"}},
		{7, "in.engine.example", SafeSearchOutcome{Redirect: "safe.engine.example"}},
		{7, "notengine.example", SafeSearchOutcome{}},
		{7, "example", SafeSearchOutcome{}},
		{7, "", SafeSearchOutcome{}},
		{filter.DefaultPolicy, "engine.example", SafeSearchOutcome{}},
		{9, "www.search.example", SafeSearchOutcome{}},
	} {
		if got := s.LookupSafeSearch(tc.policy, tc.name); got != tc.want {
			t.Errorf("%d %q = %+v, want %+v", tc.policy, tc.name, got, tc.want)
		}
	}
}

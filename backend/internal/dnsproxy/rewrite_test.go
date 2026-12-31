package dnsproxy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
)

// short lists the records of m as "name type data", with "!10" added to one with another TTL than 10.
func short(m *dns.Msg, ttl uint32) string {
	var out []string
	for _, r := range m.Answer {
		h := r.Header()
		s := h.Name + " " + dns.TypeToString[h.Rrtype] + " " + strings.TrimPrefix(r.String(), h.String())
		if h.Ttl != ttl {
			s += " !10"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// anyName answers A for every name with 192.0.2.1 and all else without data, TTL 10.
func anyName(t *testing.T) *fake {
	return &fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(q)
		m.AuthenticatedData = true
		if q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{rr(t, q.Question[0].Name+" 10 IN A 192.0.2.1")}
		}
		return m, nil
	}}
}

func TestRewrite(t *testing.T) {
	up := anyName(t)
	s := newTestServer(up, matcher{
		"evil.example":    {Blocked: true, Class: filter.Threat, ListID: 4, Rule: "evil.example"},
		"tracker.example": {Blocked: true, Class: filter.Nuisance, ListID: 3, Rule: "tracker.example"},
	}, func(o *Options) { o.Local = Local{Domains: []string{"home.arpa"}, Upstream: records(t)} })
	s.SetRewrites([]Rewrite{
		{"v4.example", "192.168.1.5"},
		{"v6.example", "fd00::5"},
		{"both.example", "192.168.1.5"}, {"both.example", "fd00::5"}, {"both.example", "192.168.1.6"},
		{"*.wild.example", "192.168.1.1"},
		{"*.sub.wild.example", "192.168.1.2"},
		{"exact.sub.wild.example", "192.168.1.3"},
		{"cname.example", "target.example"},
		{"self.example", "self.example"},
		{"one.example", "two.example"}, {"two.example", "one.example"},
		{"*.loop.example", "a.loop.example"},
		{"mixed.example", "target.example"}, {"mixed.example", "192.168.1.5"},
		{"evil.example", "192.168.1.5"},
		{"nas.home.arpa", "192.168.1.5"},
	})
	for _, tc := range []struct {
		name  string
		qtype uint16
		want  string
		calls int // of the upstream
	}{
		{"V4.example.", dns.TypeA, "V4.example. A 192.168.1.5", 0},
		{"v4.example.", dns.TypeAAAA, "", 0},
		{"v4.example.", dns.TypeHTTPS, "", 0},
		{"v4.example.", dns.TypeMX, "", 0},
		{"v6.example.", dns.TypeAAAA, "v6.example. AAAA fd00::5", 0},
		{"v6.example.", dns.TypeA, "", 0},
		{"both.example.", dns.TypeA, "both.example. A 192.168.1.5, both.example. A 192.168.1.6", 0},
		{"both.example.", dns.TypeAAAA, "both.example. AAAA fd00::5", 0},
		{"wild.example.", dns.TypeA, "wild.example. A 192.0.2.1", 1}, // not the base name
		{"x.wild.example.", dns.TypeA, "x.wild.example. A 192.168.1.1", 0},
		{"y.x.wild.example.", dns.TypeA, "y.x.wild.example. A 192.168.1.1", 0},
		{"sub.wild.example.", dns.TypeA, "sub.wild.example. A 192.168.1.1", 0},
		{"x.sub.wild.example.", dns.TypeA, "x.sub.wild.example. A 192.168.1.2", 0},
		{"exact.sub.wild.example.", dns.TypeA, "exact.sub.wild.example. A 192.168.1.3", 0},
		{"notwild.example.", dns.TypeA, "notwild.example. A 192.0.2.1", 1},
		{"cname.example.", dns.TypeA, "cname.example. CNAME target.example., target.example. A 192.0.2.1", 1},
		{"cname.example.", dns.TypeHTTPS, "cname.example. CNAME target.example.", 1},
		{"self.example.", dns.TypeA, "self.example. A 192.0.2.1", 1},
		{"one.example.", dns.TypeA, "one.example. CNAME two.example., two.example. A 192.0.2.1", 1},
		{"two.example.", dns.TypeA, "two.example. CNAME one.example., one.example. A 192.0.2.1", 1},
		{"a.loop.example.", dns.TypeA, "a.loop.example. A 192.0.2.1", 1},
		{"b.loop.example.", dns.TypeA, "b.loop.example. CNAME a.loop.example., a.loop.example. A 192.0.2.1", 1},
		{"mixed.example.", dns.TypeA, "mixed.example. A 192.168.1.5", 0},
		{"evil.example.", dns.TypeA, "evil.example. A 192.168.1.5", 0},
		{"nas.home.arpa.", dns.TypeA, "nas.home.arpa. A 192.168.1.5", 0},
	} {
		s.ClearCache()
		before := up.calls
		m := ask(s, new(dns.Msg).SetQuestion(tc.name, tc.qtype))
		if got := short(m, rewriteTTL); got != tc.want || m.Rcode != dns.RcodeSuccess {
			t.Errorf("%s %s = %q (%d), want %q", tc.name, dns.TypeToString[tc.qtype], got, m.Rcode, tc.want)
		}
		if got := up.calls - before; got != tc.calls {
			t.Errorf("%s %s: %d upstream calls, want %d", tc.name, dns.TypeToString[tc.qtype], got, tc.calls)
		}
		if rewritten := s.LookupRewrite(filter.Normalize(tc.name)) != nil; rewritten && m.AuthenticatedData {
			t.Errorf("%s: our own answer claims to be signed", tc.name)
		}
	}
	if st := s.Stats(); st.Blocked != 0 {
		t.Errorf("stats = %+v, a rewrite is no block", st)
	}
}

func TestRewrite_reports(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	s := newTestServer(anyName(t), matcher{
		"tracker.example": {Blocked: true, Class: filter.Nuisance, ListID: 3, Rule: "tracker.example"},
	}, report, func(o *Options) { o.Now = clock.now })
	s.SetRewrites([]Rewrite{
		{"a.example", "192.168.1.5"}, {"b.example", "target.example"}, {"c.example", "tracker.example"},
	})
	client := netip.MustParseAddr("192.168.1.20")
	base := event.Event{Client: client, Qtype: dns.TypeA, Result: event.Allowed, Rewritten: true}
	check := func(q string, want event.Event, records string) {
		t.Helper()
		m := ask(s, query(q))
		want.Name = filter.Normalize(q)
		if got := nextEvent(t, events); got != want {
			t.Errorf("%s = %+v, want %+v", q, got, want)
		}
		if got := short(m, rewriteTTL); got != records {
			t.Errorf("%s = %q, want %q", q, got, records)
		}
	}
	own := base
	own.Answer = netip.MustParseAddr("192.168.1.5")
	check("a.example.", own, "a.example. A 192.168.1.5")
	target := base
	target.Answer = netip.MustParseAddr("192.0.2.1")
	target.Upstream = true
	check("b.example.", target, "b.example. CNAME target.example., target.example. A 192.0.2.1")
	target.Cached, target.Upstream = true, false
	check("b.example.", target, "b.example. CNAME target.example., target.example. A 192.0.2.1")

	blocked := event.Event{
		Client: client, Qtype: dns.TypeA, Result: event.Blocked, ListID: 3, Rule: "tracker.example",
	}
	check("c.example.", blocked, "c.example. A 0.0.0.0")
	if st := s.Stats(); st.Blocked != 1 {
		t.Errorf("stats = %+v, want one blocked", st)
	}
	s.SetPause(clock.now().Add(time.Minute))
	passed := base
	passed.Answer, passed.Passed = netip.MustParseAddr("192.0.2.1"), event.Blocked
	passed.ListID, passed.Rule = 3, "tracker.example"
	passed.Upstream = true
	check("c.example.", passed, "c.example. CNAME tracker.example., tracker.example. A 192.0.2.1")
}

func TestSetRewrites_countsAtOnce(t *testing.T) {
	s := newTestServer(anyName(t), nil)
	if got := s.LookupRewrite("a.example"); got != nil {
		t.Errorf("lookup without rewrites = %v", got)
	}
	for _, tc := range []struct {
		rs   []Rewrite
		want string
	}{
		{nil, "a.example. A 192.0.2.1"}, // now in the cache
		{[]Rewrite{{"a.example", "192.168.1.5"}}, "a.example. A 192.168.1.5"},
		{[]Rewrite{{"*.example", "192.168.1.6"}}, "a.example. A 192.168.1.6"},
		{nil, "a.example. A 192.0.2.1"},
	} {
		s.SetRewrites(tc.rs)
		if got := short(ask(s, query("a.example.")), rewriteTTL); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.rs, got, tc.want)
		}
		if got := s.LookupRewrite("a.example"); !slices.Equal(got, tc.rs) {
			t.Errorf("lookup = %v, want %v", got, tc.rs)
		}
	}
}

func TestLookupRewrite(t *testing.T) {
	s := newTestServer(records(t), nil)
	both := []Rewrite{{"a.example", "192.168.1.5"}, {"a.example", "fd00::5"}}
	wild := Rewrite{"*.example", "nas.example"}
	s.SetRewrites(append(slices.Clone(both), wild, Rewrite{"a.example", "ignored.example"}))
	for name, want := range map[string][]Rewrite{
		"a.example": both, "b.example": {wild}, "example": nil, "other.test": nil, "": nil,
	} {
		got := s.LookupRewrite(name)
		if !slices.Equal(got, want) || (got == nil) != (want == nil) {
			t.Errorf("%q = %v, want %v", name, got, want)
		}
	}
	s.LookupRewrite("a.example")[0].Answer = "changed" // the caller's copy
	if got := s.LookupRewrite("a.example"); !slices.Equal(got, both) {
		t.Errorf("after the caller changed its copy: %v", got)
	}
}

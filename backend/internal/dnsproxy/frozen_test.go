package dnsproxy

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
)

// refuseAll is a client frozen to nothing at 192.168.1.20.
func refuseAll(client netip.Addr, name string) (string, bool) {
	return "domain of " + name, client == netip.MustParseAddr("192.168.1.20")
}

func TestFrozen(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	up := searchWorld(t)
	s := newTestServer(up, matcher{
		"threat.example":  {Blocked: true, Class: filter.Threat, ListID: 5, Rule: "threat.example"},
		"ad.example":      {Blocked: true, Class: filter.Ads, ListID: 3, Rule: "ad.example"},
		"own.example":     {Allowed: true, Source: "allow", Rule: "own.example"},
		"excused.example": {Allowed: true, Class: filter.Allow, Source: "https://lists.example/allow"},
	}, report, func(o *Options) {
		o.Now, o.Frozen = clock.now, refuseAll
		o.Local = Local{Domains: []string{"home.arpa"}, Upstream: up}
	})
	s.SetRewrites([]Rewrite{{"rewritten.example", "192.168.1.5"}, {"renamed.example", "target.example"}})

	s.SetDecoys([]string{"trap.example"})

	const blocked, answer, passedAnswer = "0.0.0.0 10", "192.0.2.66 60", "192.0.2.66 10"
	refused := func(name string) event.Event {
		return event.Event{Result: event.AdBlocked, Frozen: true, Rule: "domain of " + name}
	}
	for _, tc := range []struct {
		name   string
		paused bool
		answer string
		want   event.Event // the decision alone
	}{
		{"new.example", false, blocked, refused("new.example")},
		{"excused.example", false, blocked, refused("excused.example")}, // a list lifts no freeze
		{"threat.example", false, blocked, event.Event{Result: event.ThreatBlocked, ListID: 5, Rule: "threat.example"}},
		{"ad.example", false, blocked, event.Event{Result: event.AdBlocked, ListID: 3, Rule: "ad.example"}},
		{"own.example", false, answer, event.Event{Result: event.Allowed, Upstream: true}},
		{"nas.home.arpa", false, answer, event.Event{Result: event.Allowed, Upstream: true}},
		{"rewritten.example", false, "192.168.1.5 10", event.Event{Result: event.Allowed, Rewritten: true}},
		{"renamed.example", false, "", event.Event{Result: event.Allowed, Rewritten: true, Upstream: true}},
		{"paused.example", true, passedAnswer, event.Event{
			Result: event.Allowed, Passed: event.AdBlocked, Frozen: true, Upstream: true, Rule: "domain of paused.example"}},
		// What a list would have done goes first, as without the pause.
		{"ad.example", true, passedAnswer, event.Event{
			Result: event.Allowed, Passed: event.AdBlocked, Upstream: true, ListID: 3, Rule: "ad.example"}},
		{"own.example", true, answer, event.Event{Result: event.Allowed, Cached: true}},
		{"trap.example", true, passedAnswer, event.Event{
			Result: event.Allowed, Passed: event.ThreatBlocked, Decoy: true, Upstream: true, Rule: "trap.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.paused {
				s.SetPause(clock.now().Add(time.Minute))
				defer s.SetPause(time.Time{})
			}
			before := s.Stats().Blocked
			m := ask(s, query(tc.name+"."))
			got := nextEvent(t, events)
			want := tc.want
			want.Client, want.Name, want.Qtype, want.Answer = netip.MustParseAddr("192.168.1.20"), tc.name, dns.TypeA, got.Answer
			if got != want {
				t.Errorf("event %+v\nwant  %+v", got, want)
			}
			if tc.answer != "" {
				wantAnswer(t, "the answer", m, tc.answer)
			}
			if counted := s.Stats().Blocked - before; (counted == 1) != (tc.want.Result != event.Allowed) {
				t.Errorf("counted %d times", counted)
			}
		})
	}
}

// The profile never learns a redirected name, so the freeze must not refuse it. The block of an engine lets nothing past.
func TestFrozen_safeSearch(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	s := newTestServer(searchWorld(t), nil, report, func(o *Options) {
		o.Now = clock.now
		o.Frozen = func(client netip.Addr, name string) (string, bool) {
			if name == "known.engine.example" {
				return "", false
			}
			return refuseAll(client, name)
		}
	})
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: {
		Redirect: map[string]string{"search.example": "safe.search.example"}, Block: []string{"engine.example"},
	}})
	for _, tc := range []struct {
		name, answer       string
		frozen, safeSearch bool
	}{
		{"search.example", "safe.search.example.", false, true},
		{"www.search.example", "0.0.0.0 10", true, false}, // the exact name only
		{"engine.example", "0.0.0.0 10", true, false},
		{"known.engine.example", "0.0.0.0 10", false, true},
	} {
		m := ask(s, query(tc.name+"."))
		got := ""
		if c, ok := m.Answer[0].(*dns.CNAME); ok {
			got = c.Target
		} else {
			got = first(m)
		}
		if got != tc.answer {
			t.Errorf("%s: answer = %s, want %s", tc.name, got, tc.answer)
		}
		if e := nextEvent(t, events); e.Frozen != tc.frozen || e.SafeSearch != tc.safeSearch {
			t.Errorf("%s: event = %+v", tc.name, e)
		}
	}
	s.SetPause(clock.now().Add(time.Minute))
	ask(s, query("search.example."))
	if e := nextEvent(t, events); e.Frozen || e.Passed != "" || !e.SafeSearch {
		t.Errorf("paused: event = %+v", e)
	}
}

// A threat behind a refused name keeps its own name while a pause lets both through; an ad behind it does not count.
func TestFrozen_passedChain(t *testing.T) {
	for behind, want := range map[string]event.Event{
		"threat.example": {Passed: event.ThreatBlocked, ListID: 5, Rule: "threat.example"},
		"ad.example":     {Passed: event.AdBlocked, Frozen: true, Rule: "domain of new.example"},
	} {
		clock := newClock()
		events, report := reportTo()
		s := newTestServer(records(t, "new.example. 60 IN CNAME "+behind+".", behind+". 60 IN A 192.0.2.1"), matcher{
			"threat.example": {Blocked: true, Class: filter.Threat, ListID: 5, Rule: "threat.example"},
			"ad.example":     {Blocked: true, Class: filter.Ads, ListID: 3, Rule: "ad.example"},
		}, report, func(o *Options) { o.Now, o.Frozen = clock.now, refuseAll })
		s.SetPause(clock.now().Add(time.Minute))
		if m := ask(s, query("new.example.")); len(m.Answer) != 2 || m.Answer[0].Header().Ttl != 10 {
			t.Errorf("%s: answer = %v", behind, m.Answer)
		}
		got := nextEvent(t, events)
		if got = (event.Event{Passed: got.Passed, Frozen: got.Frozen, ListID: got.ListID, Rule: got.Rule}); got != want {
			t.Errorf("%s: event %+v\nwant %+v", behind, got, want)
		}
	}
}

func TestFrozen_otherClients(t *testing.T) {
	s := newTestServer(serial(searchWorld(t)), nil, func(o *Options) { o.Frozen = refuseAll })
	r := &recorder{addr: udp("192.168.1.21")}
	s.ServeDNS(r, query("new.example."))
	if got := first(r.msg); got != "192.0.2.66 60" {
		t.Errorf("another client got %s", got)
	}
	got, err := s.Resolver().LookupHost(waittest.Context(t), "new.example.")
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{"192.0.2.66", "2001:db8::66"}) {
		t.Errorf("lookup = %v, %v", got, err)
	}
}

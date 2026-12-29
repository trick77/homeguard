package dnsproxy

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
)

func TestDecoy(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	allow := func(name string) filter.Verdict { return filter.Verdict{Allowed: true, Source: "allow", Rule: name} }
	up := searchWorld(t)
	s := newTestServer(up, matcher{
		"ok.trap.example":      allow("ok.trap.example"),
		"listed.trap.example":  {Blocked: true, Class: filter.Ads, ListID: 3, Rule: "listed.trap.example"},
		"excused.trap.example": {Allowed: true, Class: filter.Allow, Source: "https://lists.example/allow"},
	}, report, func(o *Options) {
		o.Now = clock.now
		o.Local = Local{Domains: []string{"home.arpa"}, Upstream: up}
	})
	s.SetRewrites([]Rewrite{{"www.rewritten.example", "192.168.1.5"}})
	s.SetDecoys([]string{"trap.example", "nas", "backup.home.arpa", "rewritten.example"})

	const answer = "192.0.2.66"
	for _, tc := range []struct {
		name, decoy string
		paused      string // the address during a pause
		more        func(*event.Event)
	}{
		{"Trap.example.", "trap.example", answer, nil},
		{"a.b.trap.example.", "trap.example", answer, nil},
		{"listed.trap.example.", "trap.example", answer, nil},
		{"excused.trap.example.", "trap.example", answer, nil}, // a list lifts no decoy
		{"nas.", "nas", answer, nil},
		{"backup.home.arpa.", "backup.home.arpa", answer, nil},
		{"www.rewritten.example.", "rewritten.example", "192.168.1.5", func(e *event.Event) {
			e.Rewritten, e.Upstream = true, false
		}},
		{"ok.trap.example.", "", answer, nil},
		{"nottrap.example.", "", answer, nil},
		{"example.", "", answer, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := event.Event{
				Client: netip.MustParseAddr("192.168.1.20"), Name: filter.Normalize(tc.name), Qtype: dns.TypeA,
				Result: event.Allowed,
			}
			check := func(want event.Event, address string, ttl uint32) {
				t.Helper()
				m := ask(s, query(tc.name))
				if got := nextEvent(t, events); got != want {
					t.Errorf("event %+v\nwant  %+v", got, want)
				}
				wantAnswer(t, "the answer", m, fmt.Sprintf("%s %d", address, ttl))
			}
			passed := base
			passed.Answer, passed.Upstream = netip.MustParseAddr(tc.paused), true
			if tc.more != nil {
				tc.more(&passed)
			}
			ttl := uint32(60)
			if tc.decoy != "" {
				blocked := base
				blocked.Result, blocked.Decoy, blocked.Rule = event.ThreatBlocked, true, tc.decoy
				before, calls := s.Stats().Blocked, up.calls
				check(blocked, "0.0.0.0", blockedTTL)
				if got := s.Stats().Blocked - before; got != 1 || up.calls != calls {
					t.Errorf("counted %d times, asked the upstream %d times", got, up.calls-calls)
				}
				passed.Passed, passed.Decoy, passed.Rule = event.ThreatBlocked, true, tc.decoy
				ttl = blockedTTL
			}
			s.SetPolicyPause(filter.DefaultPolicy, clock.now().Add(time.Minute))
			defer s.SetPolicyPause(filter.DefaultPolicy, time.Time{})
			check(passed, tc.paused, ttl)
		})
	}
}

func TestSetDecoys_countsAtOnce(t *testing.T) {
	s := newTestServer(anyName(t), nil)
	for _, tc := range []struct {
		decoys      []string
		want, decoy string
	}{
		{nil, "192.0.2.1 10", ""}, // now in the cache
		{[]string{"a.example"}, "0.0.0.0 10", "a.example"},
		{[]string{"b.example"}, "192.0.2.1 10", ""},
		{[]string{"example"}, "0.0.0.0 10", "example"},
		{nil, "192.0.2.1 10", ""},
	} {
		s.SetDecoys(tc.decoys)
		if got := first(ask(s, query("a.example."))); got != tc.want {
			t.Errorf("%v: %s, want %s", tc.decoys, got, tc.want)
		}
		if got := s.LookupDecoy(filter.DefaultPolicy, "a.example"); got != tc.decoy {
			t.Errorf("%v: lookup = %q, want %q", tc.decoys, got, tc.decoy)
		}
	}
}

// Each policy's own allow domains count for its clients alone.
func TestLookupDecoy_policy(t *testing.T) {
	s := newTestServer(anyName(t), nil, func(o *Options) {
		o.Matcher = policies{7: {"trap.example": {Allowed: true, Source: "allow"}}}
	})
	s.SetDecoys([]string{"trap.example"})
	if got := s.LookupDecoy(7, "trap.example"); got != "" {
		t.Errorf("allowed there, got %q", got)
	}
	if got := s.LookupDecoy(8, "trap.example"); got != "trap.example" {
		t.Errorf("got %q", got)
	}
}

// Only a device that asks says something.
func TestDecoy_notForTheResolver(t *testing.T) {
	s := newTestServer(serial(searchWorld(t)), nil)
	s.SetDecoys([]string{"trap.example"})
	got, err := s.Resolver().LookupHost(waittest.Context(t), "trap.example.")
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{"192.0.2.66", "2001:db8::66"}) {
		t.Errorf("lookup = %v, %v, want the upstream's answer", got, err)
	}
}

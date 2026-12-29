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

func TestKeepDNS(t *testing.T) {
	const kid, adult = "192.168.1.20", "192.168.1.21"
	clock := newClock()
	events, report := reportTo()
	s := newTestServer(searchWorld(t), matcher{
		"doh.sb":     {Blocked: true, Class: filter.Ads, ListID: 3, Rule: "doh.sb"},
		"dot.sb":     {Blocked: true, Class: filter.Threat, ListID: 5, Rule: "dot.sb"},
		"dns.google": {Allowed: true, Source: "allow", Rule: "dns.google"},
		"doh.pub":    {Allowed: true, Class: filter.Allow, Source: "https://lists.example/allow"},
	}, report, func(o *Options) {
		o.Now = clock.now
		o.Policy = func(client netip.Addr) int64 { return map[string]int64{kid: 7, adult: 8}[client.String()] }
	})
	s.SetKeepDNS(map[int64]bool{filter.DefaultPolicy: true, 7: true, 8: false})
	s.SetRewrites([]Rewrite{{"dot.pub", "192.168.1.5"}, {"renamed.example", "dns.quad9.net"}})

	const answer = "192.0.2.66 60"
	refused := func(host string) event.Event {
		return event.Event{Result: event.AdBlocked, OwnDNS: true, Rule: host, Rcode: dns.RcodeNameError}
	}
	seen := event.Event{Result: event.Allowed, OwnDNS: true, Upstream: true}
	for _, tc := range []struct {
		client, name string
		paused       bool
		answer       string // "" for none
		want         event.Event
	}{
		{kid, "mask.icloud.com", false, "", refused("mask.icloud.com")},
		{kid, "mozilla.cloudflare-dns.com", false, "", refused("cloudflare-dns.com")},
		{kid, "doh.pub", false, "", refused("doh.pub")}, // a list lifts nothing
		{kid, "www.icloud.com", false, answer, event.Event{Result: event.Allowed, Upstream: true}},
		{kid, "dns.google", false, answer, seen},
		{adult, "mask-h2.icloud.com", false, answer, seen},
		{kid, "dns10.quad9.net", true, "192.0.2.66 10", event.Event{
			Result: event.Allowed, Passed: event.AdBlocked, OwnDNS: true, Upstream: true, Rule: "dns10.quad9.net"}},
		{kid, "dns.google", true, answer, event.Event{Result: event.Allowed, OwnDNS: true, Cached: true}},
		{adult, "mask-h2.icloud.com", true, answer, event.Event{Result: event.Allowed, OwnDNS: true, Cached: true}},
		{kid, "doh.sb", false, "0.0.0.0 10", event.Event{Result: event.AdBlocked, ListID: 3, Rule: "doh.sb"}},
		{kid, "dot.sb", false, "0.0.0.0 10", event.Event{Result: event.ThreatBlocked, ListID: 5, Rule: "dot.sb"}},
		{kid, "doh.sb", true, "192.0.2.66 10", event.Event{
			Result: event.Allowed, Passed: event.AdBlocked, OwnDNS: true, Upstream: true, ListID: 3, Rule: "doh.sb"}},
		{kid, "dot.pub", false, "192.168.1.5 10", event.Event{Result: event.Allowed, Rewritten: true}},
		{kid, "renamed.example", false, "192.0.2.66 10", event.Event{
			Result: event.Allowed, Rewritten: true, Upstream: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.paused {
				s.SetPause(clock.now().Add(time.Minute))
				defer s.SetPause(time.Time{})
			}
			before := s.Stats().Blocked
			r := &recorder{addr: udp(tc.client)}
			s.ServeDNS(r, query(tc.name+"."))
			got := nextEvent(t, events)
			want := tc.want
			want.Client, want.Name, want.Qtype, want.Answer = netip.MustParseAddr(tc.client), tc.name, dns.TypeA, got.Answer
			if got != want {
				t.Errorf("event %+v\nwant  %+v", got, want)
			}
			if r.msg.Rcode != tc.want.Rcode {
				t.Errorf("rcode = %s", dns.RcodeToString[r.msg.Rcode])
			}
			if tc.answer == "" {
				if len(r.msg.Answer) != 0 {
					t.Errorf("answer = %v", r.msg.Answer)
				}
			} else {
				wantAnswer(t, "the answer", r.msg, tc.answer)
			}
			if counted := s.Stats().Blocked - before; (counted == 1) != (tc.want.Result != event.Allowed) {
				t.Errorf("counted %d times", counted)
			}
		})
	}
}

// The switch decides first; without it the freeze refuses, and the event says both.
func TestKeepDNS_frozen(t *testing.T) {
	events, report := reportTo()
	s := newTestServer(searchWorld(t), nil, report, func(o *Options) { o.Frozen = refuseAll })
	if got := first(ask(s, query("dns.google."))); got != "0.0.0.0 10" {
		t.Errorf("answer = %s", got)
	}
	if e := nextEvent(t, events); !e.Frozen || !e.OwnDNS || e.Result != event.AdBlocked || e.Rule != "domain of dns.google" {
		t.Errorf("event = %+v", e)
	}
	s.SetKeepDNS(map[int64]bool{filter.DefaultPolicy: true})
	if m := ask(s, query("dns.google.")); m.Rcode != dns.RcodeNameError || len(m.Answer) != 0 {
		t.Errorf("answer = %v", m)
	}
	if e := nextEvent(t, events); e.Frozen || !e.OwnDNS || e.Result != event.AdBlocked || e.Rule != "dns.google" {
		t.Errorf("event = %+v", e)
	}
	// A pause says what it held back in the same order.
	s.SetPause(time.Now().Add(time.Hour))
	ask(s, query("dns.google."))
	if e := nextEvent(t, events); e.Frozen || !e.OwnDNS || e.Passed != event.AdBlocked || e.Rule != "dns.google" {
		t.Errorf("event = %+v", e)
	}
	s.SetKeepDNS(nil)
	ask(s, query("dns.google."))
	if e := nextEvent(t, events); !e.Frozen || !e.OwnDNS || e.Passed != event.AdBlocked || e.Rule != "domain of dns.google" {
		t.Errorf("event = %+v", e)
	}
}

// Every type is refused: an HTTPS record alone would do for a client.
func TestKeepDNS_everyType(t *testing.T) {
	up := searchWorld(t)
	s := newTestServer(up, nil)
	s.SetKeepDNS(map[int64]bool{filter.DefaultPolicy: true})
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeTXT} {
		if m := ask(s, new(dns.Msg).SetQuestion("mask.icloud.com.", qtype)); m.Rcode != dns.RcodeNameError {
			t.Errorf("%s = %v", dns.TypeToString[qtype], m)
		}
	}
	if up.calls != 0 {
		t.Errorf("%d upstream calls", up.calls)
	}
}

func TestSetKeepDNS(t *testing.T) {
	s := newTestServer(searchWorld(t), nil, func(o *Options) { o.Policy = func(netip.Addr) int64 { return 7 } })
	want := func(what string, rcode int) {
		t.Helper()
		if m := ask(s, query("dns.google.")); m.Rcode != rcode {
			t.Errorf("%s: %s", what, dns.RcodeToString[m.Rcode])
		}
	}
	want("at the start", dns.RcodeSuccess)
	on := map[int64]bool{7: true}
	s.SetKeepDNS(on)
	on[7] = false
	want("switched on, the map changed after", dns.RcodeNameError)
	s.SetKeepDNS(map[int64]bool{filter.DefaultPolicy: true})
	want("an unknown policy is the default one", dns.RcodeNameError)
	s.SetKeepDNS(map[int64]bool{filter.DefaultPolicy: true, 7: false})
	want("its own", dns.RcodeSuccess)
}

func TestKeepDNS_notForTheResolver(t *testing.T) {
	s := newTestServer(serial(searchWorld(t)), nil)
	s.SetKeepDNS(map[int64]bool{filter.DefaultPolicy: true})
	got, err := s.Resolver().LookupHost(waittest.Context(t), "dns.google.")
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{"192.0.2.66", "2001:db8::66"}) {
		t.Errorf("lookup = %v, %v", got, err)
	}
}

package dnsproxy

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/services"
)

// The clock starts on a Friday at 03:04:05.
const friday = 5

func TestServices(t *testing.T) {
	const kid, adult = "192.168.1.20", "192.168.1.21"
	clock := newClock()
	events, report := reportTo()
	s := newTestServer(searchWorld(t), matcher{
		"ads.tiktok.com":  {Blocked: true, Class: filter.Ads, ListID: 3, Rule: "ads.tiktok.com"},
		"evil.tiktok.com": {Blocked: true, Class: filter.Threat, ListID: 5, Rule: "evil.tiktok.com"},
		"ok.tiktok.com":   {Allowed: true, Source: "allow", Rule: "ok.tiktok.com"},
		"list.tiktok.com": {Allowed: true, Class: filter.Allow, Source: "https://lists.example/allow"},
	}, report, func(o *Options) {
		o.Now = clock.now
		o.Policy = func(client netip.Addr) int64 { return map[string]int64{kid: 7, adult: 8}[client.String()] }
	})
	s.SetServices(map[int64]services.Choice{
		filter.DefaultPolicy: {}, 7: {Blocked: []string{"tiktok"}}, 8: {Blocked: []string{"twitch"}},
	})
	s.SetRewrites([]Rewrite{{"own.tiktok.com", "192.168.1.5"}, {"renamed.example", "www.tiktok.com"}})

	const answer, blocked = "192.0.2.66 60", "0.0.0.0 10"
	refused := event.Event{Result: event.AdBlocked, Service: true, Rule: "tiktok.com"}
	for _, tc := range []struct {
		client, name string
		paused       bool
		answer       string
		want         event.Event
	}{
		{kid, "tiktok.com", false, blocked, refused},
		{kid, "www.tiktok.com", false, blocked, refused},
		{kid, "list.tiktok.com", false, blocked, refused}, // a list lifts nothing
		{kid, "twitch.tv", false, answer, event.Event{Result: event.Allowed, Upstream: true}},
		{adult, "m.tiktok.com", false, answer, event.Event{Result: event.Allowed, Upstream: true}},
		{kid, "ok.tiktok.com", false, answer, event.Event{Result: event.Allowed, Upstream: true}},
		{kid, "ads.tiktok.com", false, blocked, event.Event{Result: event.AdBlocked, ListID: 3, Rule: "ads.tiktok.com"}},
		{kid, "evil.tiktok.com", false, blocked, event.Event{
			Result: event.ThreatBlocked, ListID: 5, Rule: "evil.tiktok.com"}},
		{kid, "v.tiktok.com", true, "192.0.2.66 10", event.Event{
			Result: event.Allowed, Passed: event.AdBlocked, Service: true, Upstream: true, Rule: "tiktok.com"}},
		{kid, "ads.tiktok.com", true, "192.0.2.66 10", event.Event{
			Result: event.Allowed, Passed: event.AdBlocked, Upstream: true, ListID: 3, Rule: "ads.tiktok.com"}},
		{kid, "evil.tiktok.com", true, "192.0.2.66 10", event.Event{
			Result: event.Allowed, Passed: event.ThreatBlocked, Upstream: true, ListID: 5, Rule: "evil.tiktok.com"}},
		{kid, "own.tiktok.com", false, "192.168.1.5 10", event.Event{Result: event.Allowed, Rewritten: true}},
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
			wantAnswer(t, "the answer", r.msg, tc.answer)
			if counted := s.Stats().Blocked - before; (counted == 1) != (tc.want.Result != event.Allowed) {
				t.Errorf("counted %d times", counted)
			}
		})
	}
}

// In a free time a service is as any other name, but no client keeps its answer longer than that. A threat stays one.
func TestServices_freeTime(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	s := newTestServer(searchWorld(t), matcher{
		"evil.tiktok.com": {Blocked: true, Class: filter.Threat, ListID: 5, Rule: "evil.tiktok.com"},
	}, report, func(o *Options) { o.Now = clock.now })
	s.SetServices(map[int64]services.Choice{filter.DefaultPolicy: {
		Blocked: []string{"tiktok"}, Free: services.Schedule{{Weekday: friday, From: 3*60 + 5, To: 3*60 + 10}},
	}})
	want := func(what, name, answer string, result event.Result, service bool) {
		t.Helper()
		wantAnswer(t, what, ask(s, query(name)), answer)
		if e := nextEvent(t, events); e.Result != result || e.Service != service || e.Passed != "" {
			t.Errorf("%s: event = %+v", what, e)
		}
	}
	want("before", "tiktok.com.", "0.0.0.0 10", event.AdBlocked, true)
	clock.add(time.Minute) // 03:05:05
	want("free", "tiktok.com.", "192.0.2.66 60", event.Allowed, false)
	want("a threat", "evil.tiktok.com.", "0.0.0.0 10", event.ThreatBlocked, false)
	if domain, until := s.LookupService(filter.DefaultPolicy, "www.tiktok.com"); domain != "tiktok.com" ||
		!until.Equal(time.Date(2026, 1, 2, 3, 10, 0, 0, time.UTC)) {
		t.Errorf("LookupService = %q, %v", domain, until)
	}
	clock.add(4*time.Minute + 25*time.Second) // 30 s left
	want("near the end", "www.tiktok.com.", "192.0.2.66 30", event.Allowed, false)
	want("another service near the end", "twitch.tv.", "192.0.2.66 60", event.Allowed, false)
	clock.add(29*time.Second + 500*time.Millisecond)
	want("in the last second", "v.tiktok.com.", "192.0.2.66 1", event.Allowed, false)
	clock.add(500 * time.Millisecond)
	want("over", "tiktok.com.", "0.0.0.0 10", event.AdBlocked, true)
	if _, until := s.LookupService(filter.DefaultPolicy, "tiktok.com"); !until.IsZero() {
		t.Errorf("free until %v", until)
	}
}

// The block wins over the redirect, which is back in a free time; and it comes before the freeze.
func TestServices_safeSearchAndFrozen(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	s := newTestServer(searchWorld(t), nil, report, func(o *Options) { o.Now, o.Frozen = clock.now, refuseAll })
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: {
		Redirect: map[string]string{"www.youtube.com": "safe.search.example"},
	}})
	choice := services.Choice{Blocked: []string{"youtube"}}
	s.SetServices(map[int64]services.Choice{filter.DefaultPolicy: choice})
	wantAnswer(t, "redirected and blocked", ask(s, query("www.youtube.com.")), "0.0.0.0 10")
	if e := nextEvent(t, events); !e.Service || e.SafeSearch || e.Frozen || e.Rule != "youtube.com" {
		t.Errorf("event = %+v", e)
	}
	ask(s, query("other.example."))
	if e := nextEvent(t, events); e.Service || !e.Frozen {
		t.Errorf("event = %+v", e)
	}
	choice.Free = services.Schedule{{Weekday: friday, From: 0, To: 1440}}
	s.SetServices(map[int64]services.Choice{filter.DefaultPolicy: choice})
	wantAnswer(t, "redirected and free", ask(s, query("www.youtube.com.")), "192.0.2.1 10")
	if e := nextEvent(t, events); e.Service || !e.SafeSearch || e.Frozen {
		t.Errorf("event = %+v", e)
	}
	ask(s, query("m.youtube.com."))
	if e := nextEvent(t, events); e.Service || !e.Frozen {
		t.Errorf("a freeze counts in a free time too: %+v", e)
	}
}

func TestSetServices(t *testing.T) {
	up := searchWorld(t)
	s := newTestServer(up, nil, func(o *Options) { o.Policy = func(netip.Addr) int64 { return 7 } })
	tiktok := services.Choice{Blocked: []string{"tiktok"}}
	s.SetServices(map[int64]services.Choice{filter.DefaultPolicy: tiktok})
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeTXT} {
		m := ask(s, new(dns.Msg).SetQuestion("tiktok.com.", qtype)) // an unknown policy is the default one
		if hasData := qtype == dns.TypeA || qtype == dns.TypeAAAA; (len(m.Answer) != 0) != hasData || m.Rcode != 0 {
			t.Errorf("%s = %v", dns.TypeToString[qtype], m)
		}
	}
	if up.calls != 0 {
		t.Errorf("%d upstream calls", up.calls)
	}
	s.SetServices(map[int64]services.Choice{filter.DefaultPolicy: tiktok, 7: {}})
	wantAnswer(t, "its own", ask(s, query("tiktok.com.")), "192.0.2.66 60")
}

func TestServices_notForTheResolver(t *testing.T) {
	s := newTestServer(serial(searchWorld(t)), nil)
	s.SetServices(map[int64]services.Choice{filter.DefaultPolicy: {Blocked: []string{"tiktok"}}})
	if got, err := s.Resolver().LookupHost(waittest.Context(t), "tiktok.com."); err != nil || len(got) != 2 {
		t.Errorf("lookup = %v, %v", got, err)
	}
}

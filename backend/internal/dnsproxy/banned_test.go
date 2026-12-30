package dnsproxy

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
)

// banned is the client at 192.168.1.20.
func banned(client netip.Addr) bool { return client == netip.MustParseAddr("192.168.1.20") }

// Nothing gets past a ban, neither the owner's own rules nor a pause.
func TestBanned(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	up := searchWorld(t)
	s := newTestServer(up, matcher{
		"threat.example": {Blocked: true, Class: filter.Threat, ListID: 5, Rule: "threat.example"},
		"ad.example":     {Blocked: true, Class: filter.Ads, ListID: 3, Rule: "ad.example"},
		"own.example":    {Allowed: true, Source: "allow", Rule: "own.example"},
		"dns.google":     {Allowed: true, Source: "allow", Rule: "dns.google"},
		// A list errs: no other device's question for these is a threat.
		"listed.home.arpa":         {Blocked: true, Class: filter.Threat, ListID: 5, Rule: "home.arpa"},
		"listed.rewritten.example": {Blocked: true, Class: filter.Threat, ListID: 5, Rule: "rewritten.example"},
	}, report, func(o *Options) {
		o.Now, o.Banned, o.Frozen = clock.now, banned, refuseAll
		o.Local = Local{Domains: []string{"home.arpa"}, Upstream: up}
	})
	s.SetRewrites([]Rewrite{{"rewritten.example", "192.168.1.5"}, {"listed.rewritten.example", "192.168.1.5"}})
	s.SetDecoys([]string{"trap.example"})
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: {
		Redirect: map[string]string{"search.example": "safe.search.example"},
	}})
	// Another client has it cached.
	s.ServeDNS(&recorder{addr: udp("192.168.1.21")}, query("cached.example."))
	nextEvent(t, events)

	refused := event.Event{Result: event.AdBlocked, Banned: true}
	for pause, set := range map[string]func(until time.Time){
		"no pause":          func(time.Time) {},
		"pause":             s.SetPause,
		"the profile's own": func(until time.Time) { s.SetPolicyPause(filter.DefaultPolicy, until) },
	} {
		for name, want := range map[string]event.Event{
			"new.example":       refused,
			"cached.example":    refused,
			"own.example":       refused,
			"ad.example":        refused,
			"nas.home.arpa":     refused,
			"rewritten.example": refused,
			"search.example":    refused,
			"dns.google":        refused,
			"mask.icloud.com":   refused,
			"listed.home.arpa":  refused,

			"listed.rewritten.example": refused,

			"threat.example": {Result: event.ThreatBlocked, ListID: 5, Rule: "threat.example"},
			"trap.example":   {Result: event.ThreatBlocked, Decoy: true, Rule: "trap.example"},
		} {
			t.Run(pause+"/"+name, func(t *testing.T) {
				set(clock.now().Add(time.Minute))
				defer set(time.Time{})
				before := s.Stats().Blocked
				m := ask(s, query(name+"."))
				got := nextEvent(t, events)
				want.Client, want.Name, want.Qtype = netip.MustParseAddr("192.168.1.20"), name, dns.TypeA
				want.Answer = got.Answer
				if name == "dns.google" || name == "mask.icloud.com" {
					want.Rcode = dns.RcodeNameError
				} else {
					wantAnswer(t, "the answer", m, "0.0.0.0 10")
				}
				if got != want || m.Rcode != want.Rcode {
					t.Errorf("event %+v\nwant  %+v", got, want)
				}
				if n := s.Stats().Blocked - before; n != 1 {
					t.Errorf("counted %d times", n)
				}
			})
		}
	}
}

// These answers keep a client from encrypted DNS elsewhere, which would get past the ban.
func TestBanned_staysHere(t *testing.T) {
	s := newTestServer(searchWorld(t), nil, func(o *Options) { o.Banned = banned })
	if m := ask(s, query("use-application-dns.net.")); m.Rcode != dns.RcodeNameError {
		t.Errorf("canary: %v", m)
	}
	if m := ask(s, query("_dns.resolver.arpa.")); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("discovery: %v", m)
	}
}

func TestBanned_otherClients(t *testing.T) {
	s := newTestServer(serial(searchWorld(t)), nil, func(o *Options) { o.Banned = banned })
	r := &recorder{addr: udp("192.168.1.21")}
	s.ServeDNS(r, query("new.example."))
	if got := first(r.msg); got != "192.0.2.66 60" {
		t.Errorf("another client got %s", got)
	}
	if got, err := s.Resolver().LookupHost(waittest.Context(t), "new.example."); err != nil || len(got) != 2 {
		t.Errorf("lookup = %v, %v", got, err)
	}
}

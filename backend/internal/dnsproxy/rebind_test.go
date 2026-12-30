package dnsproxy

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
)

func TestAtHome(t *testing.T) {
	for addr, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "172.31.255.255": true, "192.168.1.1": true, "169.254.1.1": true,
		"127.0.0.1": true, "::1": true, "fd00::1": true, "fe80::1": true, "::ffff:192.168.1.1": true,
		"0.0.0.0": false, "::": false, "127.0.0.2": false, "100.64.0.1": false, "172.32.0.1": false,
		"192.0.2.1": false, "2001:db8::1": false,
	} {
		if got := atHome(netip.MustParseAddr(addr).Unmap()); got != want {
			t.Errorf("atHome(%s) = %t, want %t", addr, got, want)
		}
	}
}

// homeWorld answers every name with one address at home, hidden behind a CNAME or in a hint too.
func homeWorld(t *testing.T) *fake {
	return &fake{fn: func(req *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(req)
		q := req.Question[0]
		switch q.Qtype {
		case dns.TypeA:
			if q.Name == "alias.example." {
				m.Answer = append(m.Answer, rr(t, q.Name+" 60 IN CNAME in.example."), rr(t, "in.example. 60 IN A 192.168.1.1"))
				return m, nil
			}
			m.Answer = append(m.Answer, rr(t, q.Name+" 60 IN A 192.0.2.7"), rr(t, q.Name+" 60 IN A 192.168.1.1"))
		case dns.TypeAAAA:
			m.Answer = append(m.Answer, rr(t, q.Name+" 60 IN AAAA fd00::1"))
		case dns.TypeHTTPS:
			m.Answer = append(m.Answer, rr(t, q.Name+" 60 IN HTTPS 1 . ipv4hint=192.0.2.7,192.168.1.1"))
		case dns.TypeSVCB:
			m.Answer = append(m.Answer, rr(t, q.Name+" 60 IN SVCB 1 . ipv6hint=fd00::1"))
		}
		return m, nil
	}}
}

func TestRebindProtection(t *testing.T) {
	const client, home, homeSix = "192.168.1.20", "192.168.1.1", "fd00::1"
	clock := newClock()
	events, report := reportTo()
	s := newTestServer(homeWorld(t), matcher{
		"mine.example":   {Allowed: true, Source: "allow", Rule: "mine.example"},
		"listed.example": {Allowed: true, Class: filter.Allow, Source: "https://lists.example/allow"},
		"ads.example":    {Blocked: true, Class: filter.Ads, ListID: 3, Rule: "ads.example"},
	}, report, func(o *Options) { o.Now = clock.now })
	s.SetRewrites([]Rewrite{{"nas.example", home}, {"renamed.example", "in.example"}})

	refused := func(addr string) event.Event {
		return event.Event{Result: event.AdBlocked, Rebind: true, Rule: addr}
	}
	allowed := event.Event{Result: event.Allowed}
	rewritten := event.Event{Result: event.Allowed, Rewritten: true}
	for _, tc := range []struct {
		what, name  string
		qtype       uint16
		off, paused bool
		want        event.Event
	}{
		{"off", "evil.example", dns.TypeA, true, false, allowed},
		{"second address, from the cache", "evil.example", dns.TypeA, false, false, refused(home)},
		{"IPv6", "evil.example", dns.TypeAAAA, false, false, refused(homeSix)},
		{"HTTPS hint", "evil.example", dns.TypeHTTPS, false, false, refused(home)},
		{"SVCB hint", "evil.example", dns.TypeSVCB, false, false, refused(homeSix)},
		{"behind a CNAME", "alias.example", dns.TypeA, false, false, refused(home)},
		{"an allow list lifts nothing", "listed.example", dns.TypeA, false, false, refused(home)},
		{"the owner's allow domain", "mine.example", dns.TypeA, false, false, allowed},
		{"at home by design", "192-168-1-5.abc.plex.direct", dns.TypeA, false, false, allowed},
		{"a single label", "localhost", dns.TypeA, false, false, allowed},
		{"a name of the router's", "nas.lan", dns.TypeA, false, false, allowed},
		{"the router itself", "fritz.box", dns.TypeA, false, false, allowed},
		{"only looks like the router's", "notfritz.box", dns.TypeA, false, false, refused(home)},
		{"a rewrite to an address", "nas.example", dns.TypeA, false, false, rewritten},
		{"a rewrite to a name", "renamed.example", dns.TypeA, false, false, rewritten},
		{"a list goes first", "ads.example", dns.TypeA, false, false,
			event.Event{Result: event.AdBlocked, ListID: 3, Rule: "ads.example"}},
		{"paused", "evil.example", dns.TypeA, false, true,
			event.Event{Result: event.Allowed, Passed: event.AdBlocked, Rebind: true, Rule: home}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			s.SetRebindProtection(!tc.off)
			if tc.paused {
				s.SetPause(clock.now().Add(time.Minute))
				defer s.SetPause(time.Time{})
			}
			before := s.Stats().Blocked
			r := &recorder{addr: udp(client)}
			s.ServeDNS(r, new(dns.Msg).SetQuestion(dns.Fqdn(tc.name), tc.qtype))
			got := nextEvent(t, events)
			want := tc.want
			want.Client, want.Name, want.Qtype = netip.MustParseAddr(client), tc.name, tc.qtype
			want.Answer, want.Cached, want.Upstream = got.Answer, got.Cached, got.Upstream
			if got != want {
				t.Errorf("event %+v\nwant  %+v", got, want)
			}
			blocked := tc.want.Result == event.AdBlocked
			if leaks := homeAddr(r.msg).IsValid(); leaks == blocked {
				t.Errorf("an address at home in the answer: %t\n%s", leaks, r.msg)
			}
			if counted := s.Stats().Blocked - before; (counted == 1) != blocked {
				t.Errorf("counted %d times", counted)
			}
		})
	}
}

// Notifications and lists may go to a host at home by a public name.
func TestRebindProtection_ownLookups(t *testing.T) {
	s := newTestServer(homeWorld(t), nil)
	s.SetRebindProtection(true)
	if m := s.AnswerUnfiltered(t.Context(), query("evil.example.")); !homeAddr(m).IsValid() {
		t.Errorf("answer = %s", m)
	}
}

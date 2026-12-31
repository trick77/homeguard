package dnsproxy

import (
	"context"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
)

// spy is an upstream that notes the names it is asked for, one question at a time.
type spy struct {
	name  string
	names []string
	down  bool
	rcode int // of an answer without records, 0 for a proper one
}

func (u *spy) String() string  { return u.name }
func (u *spy) Address() string { return u.name }
func (*spy) Encrypted() bool   { return true }

func (u *spy) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	u.names = append(u.names, filter.Normalize(q.Question[0].Name))
	if u.down {
		return broken(q)
	}
	m := new(dns.Msg).SetReply(q)
	if u.rcode != 0 {
		m.Rcode = u.rcode
		return m, nil
	}
	h := dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}
	m.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(192, 0, 2, 1)}}
	return m, nil
}

func (u *spy) wantAsked(t *testing.T, names ...string) {
	t.Helper()
	if !slices.Equal(u.names, names) {
		t.Errorf("%s was asked for %q, want %q", u.name, u.names, names)
	}
}

const adultList = 31

// routedServer routes adultList and elsewhere.example to the second upstream it returns; policy 7 blocks adultList too.
func routedServer(t *testing.T, change ...func(*Options)) (s *Server, usual, other *spy) {
	t.Helper()
	f := filter.New(filter.Options{Dir: t.TempDir(), Log: slog.New(slog.DiscardHandler)})
	f.SetPolicies([]string{"fine.adult.example"}, nil, []filter.PolicySpec{{ID: 7, Lists: []int64{adultList}}, {ID: 8}})
	f.SetLists([]filter.ListSpec{
		{
			ID: adultList, Pasted: true, Class: filter.Nuisance,
			Content: "||adult.example^\n||bad.example^\n@@||not.adult.example^",
		},
		{ID: 32, Pasted: true, Class: filter.Threat, Content: "||bad.example^"},
	})
	usual, other = &spy{name: "usual"}, &spy{name: "other"}
	s = newTestServer(usual, nil, append(change, func(o *Options) {
		o.Matcher, o.Listed = f, f.ListedIn
		o.Policy = func(client netip.Addr) int64 {
			return map[string]int64{listedKid: 7, listedAdult: 8}[client.String()]
		}
	})...)
	s.SetRoutes([]Route{{
		ID: 5, Domains: []string{"elsewhere.example"}, Lists: []int64{adultList}, Upstreams: []Upstream{other},
	}})
	return s, usual, other
}

func askFrom(s *Server, client, name string) *dns.Msg {
	r := &recorder{addr: udp(client)}
	s.ServeDNS(r, query(name))
	return r.msg
}

func TestRoute_whoIsAsked(t *testing.T) {
	events, report := reportTo()
	s, usual, other := routedServer(t, report)
	for _, tc := range []struct {
		name  string
		route int64
	}{
		{"adult.example", 5},
		{"www.adult.example", 5},
		{"elsewhere.example", 5},
		{"a.elsewhere.example", 5},
		{"notelsewhere.example", 0},
		{"not.adult.example", 0}, // the list's own exception
		{"plain.example", 0},
	} {
		usual.names, other.names = nil, nil
		askFrom(s, listedAdult, tc.name+".")
		if e := nextEvent(t, events); e.Route != tc.route || !e.Upstream {
			t.Errorf("%s: event %+v, want route %d", tc.name, e, tc.route)
		}
		if tc.route == 0 {
			usual.wantAsked(t, tc.name)
			other.wantAsked(t)
		} else {
			usual.wantAsked(t)
			other.wantAsked(t, tc.name)
		}
		askFrom(s, listedAdult, tc.name+".")
		if e := nextEvent(t, events); e.Route != tc.route || !e.Cached {
			t.Errorf("%s from the cache: event %+v, want route %d", tc.name, e, tc.route)
		}
		if got := s.LookupRoute(tc.name); got != tc.route {
			t.Errorf("LookupRoute(%s) = %d, want %d", tc.name, got, tc.route)
		}
	}
}

// A block wins, a route must not undo it; what the owner or a pause lets through goes by the route.
func TestRoute_blocksComeFirst(t *testing.T) {
	s, usual, other := routedServer(t)
	askFrom(s, listedKid, "adult.example.")
	askFrom(s, listedAdult, "bad.example.") // a threat for everybody
	other.wantAsked(t)
	askFrom(s, listedKid, "fine.adult.example.")
	other.wantAsked(t, "fine.adult.example")
	s.SetPause(time.Now().Add(time.Hour))
	askFrom(s, listedKid, "adult.example.")
	other.wantAsked(t, "fine.adult.example", "adult.example")
	usual.wantAsked(t)
}

func TestRoute_firstOneCounts(t *testing.T) {
	s, _, _ := routedServer(t)
	s.SetRoutes([]Route{
		{ID: 2, Domains: []string{"a.example"}, Upstreams: []Upstream{&fake{fn: reply(dns.RcodeSuccess)}}},
		{ID: 1, Domains: []string{"example"}, Upstreams: []Upstream{&fake{fn: reply(dns.RcodeSuccess)}}},
	})
	if a, b := s.LookupRoute("x.a.example"), s.LookupRoute("b.example"); a != 2 || b != 1 {
		t.Errorf("routes = %d, %d, want 2, 1", a, b)
	}
}

// The usual upstream must never learn a routed name, whatever happens to the route's own.
func TestRoute_failsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, usual, other := routedServer(t)
		other.down = true
		began := time.Now()
		for range 2 * maxFailures {
			if m := askFrom(s, listedAdult, "adult.example."); m.Rcode != dns.RcodeServerFailure {
				t.Errorf("answer = %v, want SERVFAIL", m)
			}
			time.Sleep(time.Minute)
		}
		usual.wantAsked(t)
		if st := s.Stats(); st.Failed != 0 || st.FailedLately != 0 {
			t.Errorf("stats = %+v, want no failure: the rest works", st)
		}
		if got := s.RouteFailures(); !maps.EqualFunc(got, map[int64]time.Time{5: began}, time.Time.Equal) {
			t.Errorf("failures = %v, want route 5 since %v", got, began)
		}
		other.down = false
		askFrom(s, listedAdult, "adult.example.")
		if got := s.RouteFailures(); len(got) != 0 {
			t.Errorf("failures = %v after an answer", got)
		}
	})
}

// A resolver that refuses all, as one whose account ran out, is a failure too; one name it cannot answer is none.
func TestRoute_refused(t *testing.T) {
	s, usual, other := routedServer(t)
	other.rcode = dns.RcodeServerFailure
	askFrom(s, listedAdult, "a.adult.example.")
	if got := s.RouteFailures(); len(got) != 0 {
		t.Errorf("failures = %v after a SERVFAIL", got)
	}
	other.rcode = dns.RcodeRefused
	askFrom(s, listedAdult, "b.adult.example.")
	if got := s.RouteFailures(); got[5].IsZero() {
		t.Errorf("failures = %v, want route 5", got)
	}
	other.rcode = 0
	askFrom(s, listedAdult, "c.adult.example.")
	if got := s.RouteFailures(); len(got) != 0 {
		t.Errorf("failures = %v after an answer", got)
	}
	usual.wantAsked(t)
}

func TestRoute_refreshInTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, usual, other := routedServer(t)
		s.SetCache(CacheOptions{Size: 100, Optimistic: true})
		askFrom(s, listedAdult, "adult.example.")
		time.Sleep(2 * time.Minute)
		askFrom(s, listedAdult, "adult.example.")
		synctest.Wait()
		other.wantAsked(t, "adult.example", "adult.example")
		usual.wantAsked(t)
	})
}

func TestRoute_otherWaysToAName(t *testing.T) {
	s, usual, other := routedServer(t)
	s.SetRewrites([]Rewrite{{Domain: "mine.example", Answer: "target.elsewhere.example"}})
	askFrom(s, listedAdult, "mine.example.")
	other.wantAsked(t, "target.elsewhere.example")
	s.AnswerUnfiltered(t.Context(), query("own.elsewhere.example."))
	other.wantAsked(t, "target.elsewhere.example", "own.elsewhere.example")
	usual.wantAsked(t)
}

func TestRoute_safeSearchTarget(t *testing.T) {
	events, report := reportTo()
	s, usual, other := routedServer(t, report)
	const target = "safe.engine.example"
	s.SetSafeSearch(map[int64]SafeSearch{8: {Redirect: map[string]string{"www.engine.example": target}}})
	s.SetRoutes([]Route{{ID: 6, Domains: []string{target}, Upstreams: []Upstream{other}}})
	askFrom(s, listedAdult, "www.engine.example.")
	if e := nextEvent(t, events); e.Route != 6 || !e.SafeSearch || e.Result != event.Allowed {
		t.Errorf("event = %+v, want route 6", e)
	}
	other.wantAsked(t, target)
	usual.wantAsked(t)
}

func TestSetRoutes_clearsTheCacheOnAChangeOnly(t *testing.T) {
	s, usual, other := routedServer(t)
	askFrom(s, listedAdult, "plain.example.")
	routes := func(domain string) []Route {
		return []Route{{ID: 5, Domains: []string{domain}, Upstreams: []Upstream{other}}}
	}
	s.SetRoutes(routes("plain.example"))
	askFrom(s, listedAdult, "plain.example.")
	usual.wantAsked(t, "plain.example")
	other.wantAsked(t, "plain.example")
	s.SetRoutes(routes("plain.example"))
	askFrom(s, listedAdult, "plain.example.")
	other.wantAsked(t, "plain.example") // still cached
	s.SetRoutes(nil)
	askFrom(s, listedAdult, "plain.example.")
	usual.wantAsked(t, "plain.example", "plain.example")
}

func TestTakeCounters_routesApart(t *testing.T) {
	s, usual, _ := routedServer(t)
	s.SetRoutes([]Route{{ID: 5, Domains: []string{"elsewhere.example"}, Upstreams: []Upstream{usual}}})
	askFrom(s, listedAdult, "plain.example.")
	askFrom(s, listedAdult, "elsewhere.example.")
	got := s.TakeCounters().Upstreams
	if len(got) != 2 || got[0].Route != 0 || got[1].Route != 5 || got[0].Upstream != got[1].Upstream ||
		got[0].Queries != 1 || got[1].Queries != 1 {
		t.Errorf("counted %+v, want the same upstream once for each", got)
	}
}

func TestParseRouteUpstream(t *testing.T) {
	for address, ok := range map[string]bool{
		"tls://192.0.2.1": true, "https://192.0.2.1/dns-query": true, "192.0.2.1": false, "192.0.2.1:5353": false, "x": false,
	} {
		if _, err := ParseRouteUpstream(address); (err == nil) != ok {
			t.Errorf("%s: %v", address, err)
		}
	}
}

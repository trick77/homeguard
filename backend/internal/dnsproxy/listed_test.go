package dnsproxy

import (
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/safesearch"
)

// listing is a filter that notes the names ListedExcept is asked for.
type listing struct {
	*filter.Filter
	asked []string // "class name"
}

func (l *listing) ListedExcept(class filter.Class, name string, skip func(string) bool) filter.Verdict {
	l.asked = append(l.asked, string(class)+" "+name)
	return l.Filter.ListedExcept(class, name, skip)
}

const (
	resolverList, engineList = 21, 22

	listedKid, listedAdult = "192.168.1.20", "192.168.1.21" // of policy 7 and 8
)

// listedServer has one list of resolvers and one of engines. The owner allows ok.resolver.example and ok.engine.example.
func listedServer(t *testing.T, resolvers, engines string, change ...func(*Options)) (*Server, *listing) {
	t.Helper()
	f := &listing{Filter: filter.New(filter.Options{Dir: t.TempDir(), Log: slog.New(slog.DiscardHandler)})}
	f.SetPolicies([]string{"ok.resolver.example", "ok.engine.example"}, nil, []filter.PolicySpec{{ID: 7}, {ID: 8}})
	f.SetLists([]filter.ListSpec{
		{ID: resolverList, Pasted: true, Class: filter.Resolvers, Content: resolvers},
		{ID: engineList, Pasted: true, Class: filter.Engines, Content: engines},
	})
	s := newTestServer(searchWorld(t), nil, append(change, func(o *Options) {
		o.Matcher = f
		o.Policy = func(client netip.Addr) int64 {
			return map[string]int64{listedKid: 7, listedAdult: 8}[client.String()]
		}
	})...)
	return s, f
}

// listedCase is a query and what comes of it.
type listedCase struct {
	what, client, name string
	paused             bool
	rcode              int
	answer             string // of the first address, "" for none
	reason             string
	want               event.Event // without who asked for what
	asked              []string    // of the lists
}

func (tc listedCase) run(t *testing.T, s *Server, f *listing, events <-chan event.Event) {
	t.Helper()
	if tc.paused {
		s.SetPause(time.Now().Add(time.Hour))
		defer s.SetPause(time.Time{})
	}
	s.ClearCache()
	f.asked = nil
	q := query(tc.name + ".")
	q.SetEdns0(ednsSize, false)
	r := &recorder{addr: udp(tc.client)}
	s.ServeDNS(r, q)
	got, want := nextEvent(t, events), tc.want
	want.Client, want.Name, want.Qtype = netip.MustParseAddr(tc.client), tc.name, dns.TypeA
	want.Rcode, want.Answer = tc.rcode, got.Answer
	if got != want {
		t.Errorf("event %+v\nwant  %+v", got, want)
	}
	if r.msg.Rcode != tc.rcode {
		t.Errorf("rcode = %s", dns.RcodeToString[r.msg.Rcode])
	}
	if tc.answer == "" {
		if len(r.msg.Answer) != 0 {
			t.Errorf("answer = %v", r.msg.Answer)
		}
	} else {
		wantAnswer(t, "the answer", r.msg, tc.answer)
	}
	if reason := reasonIn(t, r.msg); reason != tc.reason {
		t.Errorf("reason = %q, want %q", reason, tc.reason)
	}
	if !slices.Equal(f.asked, tc.asked) {
		t.Errorf("lists asked for %q, want %q", f.asked, tc.asked)
	}
}

const (
	upstreamsAnswer = "192.0.2.66 60"
	passedAnswer    = "192.0.2.66 10"
)

func TestKeepDNS_listed(t *testing.T) {
	events, report := reportTo()
	s, f := listedServer(t, "||resolver.example^\n||google^\n||nas.home.arpa^\n@@||fine.resolver.example^", "",
		report, func(o *Options) {
			o.Local = Local{Domains: []string{"home.arpa"}, Upstream: searchWorld(t)}
		})
	s.SetKeepDNS(map[int64]bool{filter.DefaultPolicy: true, 7: true, 8: false})
	const reason = "Blocked: other DNS resolver"
	seen := event.Event{Result: event.Allowed, Upstream: true}
	for _, tc := range []listedCase{
		{what: "on the list", client: listedKid, name: "dns.resolver.example", rcode: dns.RcodeNameError, reason: reason,
			want:  event.Event{Result: event.AdBlocked, OwnDNS: true, ListID: resolverList, Rule: "resolver.example"},
			asked: []string{"resolvers dns.resolver.example"}},
		{what: "a built-in one wins", client: listedKid, name: "dns.google", rcode: dns.RcodeNameError, reason: reason,
			want: event.Event{Result: event.AdBlocked, OwnDNS: true, Rule: "dns.google"}},
		{what: "on no list", client: listedKid, name: "www.example", answer: upstreamsAnswer, want: seen,
			asked: []string{"resolvers www.example"}},
		{what: "excepted by the list", client: listedKid, name: "fine.resolver.example", answer: upstreamsAnswer,
			want: seen, asked: []string{"resolvers fine.resolver.example"}},
		{what: "without the switch", client: listedAdult, name: "dns.resolver.example", answer: upstreamsAnswer, want: seen},
		{what: "allowed by the owner", client: listedKid, name: "ok.resolver.example", answer: upstreamsAnswer, want: seen},
		{what: "a local name", client: listedKid, name: "nas.home.arpa", answer: upstreamsAnswer, want: seen},
		{what: "paused", client: listedKid, name: "dns.resolver.example", paused: true, answer: passedAnswer,
			want: event.Event{Result: event.Allowed, Passed: event.AdBlocked, OwnDNS: true, Upstream: true,
				ListID: resolverList, Rule: "resolver.example"},
			asked: []string{"resolvers dns.resolver.example"}},
		{what: "paused without the switch", client: listedAdult, name: "dns.resolver.example", paused: true,
			answer: upstreamsAnswer, want: seen},
	} {
		t.Run(tc.what, func(t *testing.T) { tc.run(t, s, f, events) })
	}
}

// homeguard's own lookups are never held.
func TestListed_notForTheResolver(t *testing.T) {
	s, _ := listedServer(t, "||both.example^", "||both.example^", func(o *Options) {
		o.Upstreams = []Upstream{serial(o.Upstreams[0])}
	})
	s.SetKeepDNS(map[int64]bool{filter.DefaultPolicy: true})
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: {Search: true}})
	got, err := s.Resolver().LookupHost(waittest.Context(t), "both.example.")
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{"192.0.2.66", "2001:db8::66"}) {
		t.Errorf("lookup = %v, %v", got, err)
	}
}

func TestSafeSearch_listed(t *testing.T) {
	events, report := reportTo()
	const list = "||engine.example^\n||google.com^\n||alpha.duckduckgo.com^\n" +
		"@@||startpage.com^\n@@||fine.engine.example^"
	s, f := listedServer(t, "", list, report)
	table := func(c safesearch.Choice) SafeSearch {
		return SafeSearch{Redirect: safesearch.Redirects(c), Block: safesearch.Blocked(c), Search: c.Search}
	}
	const reason, zero = "Blocked: search engine without safe search", "0.0.0.0 10"
	search := table(safesearch.Choice{Search: true})
	youTube := table(safesearch.Choice{YouTube: safesearch.YouTubeStrict})
	seen := event.Event{Result: event.Allowed, Upstream: true}
	blocked := func(listID int64, rule string) event.Event {
		return event.Event{Result: event.AdBlocked, SafeSearch: true, ListID: listID, Rule: rule}
	}
	for _, tc := range []struct {
		listedCase
		kid SafeSearch
	}{
		{listedCase{what: "on the list", name: "www.engine.example", answer: zero, reason: reason,
			want: blocked(engineList, "engine.example"), asked: []string{"engines www.engine.example"}}, search},
		{listedCase{what: "below a provider's domain", name: "alpha.duckduckgo.com", answer: zero, reason: reason,
			want: blocked(engineList, "alpha.duckduckgo.com"), asked: []string{"engines alpha.duckduckgo.com"}}, search},
		{listedCase{what: "excepted by the list", name: "fine.engine.example", answer: upstreamsAnswer, want: seen,
			asked: []string{"engines fine.engine.example"}}, search},
		{listedCase{what: "a list lifts no built-in block", name: "startpage.com", answer: zero, reason: reason,
			want: blocked(0, "startpage.com")}, search},
		{listedCase{what: "a rule above a redirect, another name", name: "maps.google.com", answer: upstreamsAnswer,
			want: seen, asked: []string{"engines maps.google.com"}}, search},
		{listedCase{what: "only YouTube", name: "www.engine.example", answer: upstreamsAnswer, want: seen}, youTube},
		{listedCase{what: "without Safe Search", name: "www.engine.example", answer: upstreamsAnswer, want: seen},
			SafeSearch{}},
		{listedCase{what: "allowed by the owner", name: "ok.engine.example", answer: upstreamsAnswer, want: seen}, search},
		{listedCase{what: "paused", name: "www.engine.example", paused: true, answer: passedAnswer,
			want: event.Event{Result: event.Allowed, Passed: event.AdBlocked, Upstream: true,
				ListID: engineList, Rule: "engine.example"},
			asked: []string{"engines www.engine.example"}}, search},
	} {
		t.Run(tc.what, func(t *testing.T) {
			tc.client = listedKid
			s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: search, 7: tc.kid})
			tc.run(t, s, f, events)
		})
	}

	// A rule above a redirect does not touch the redirect either.
	f.asked = nil
	const safe = "www.google.com. CNAME forcesafesearch.google.com., forcesafesearch.google.com. A 192.0.2.66"
	s.SetSafeSearch(map[int64]SafeSearch{7: search})
	if got := plainly(ask(s, query("www.google.com."))); got != safe || len(f.asked) != 0 {
		t.Errorf("www.google.com = %q, lists asked for %q", got, f.asked)
	}
}

// A rule above a redirect hides no narrower one, of another list or of its own.
func TestSafeSearch_listedBelowATooWideRule(t *testing.T) {
	const narrowList = 23
	for what, tc := range map[string]struct {
		wide, narrow string
		listID       int64
	}{
		"in another list": {"||duckduckgo.com^", "||alpha.duckduckgo.com^", narrowList},
		"an important one": {"||duckduckgo.com^$important\n||alpha.duckduckgo.com^", "||other.example^",
			engineList},
	} {
		t.Run(what, func(t *testing.T) {
			events, report := reportTo()
			s, f := listedServer(t, "", "", report)
			f.SetLists([]filter.ListSpec{
				{ID: engineList, Pasted: true, Class: filter.Engines, Content: tc.wide},
				{ID: narrowList, Pasted: true, Class: filter.Engines, Content: tc.narrow},
			})
			c := safesearch.Choice{Search: true}
			s.SetSafeSearch(map[int64]SafeSearch{
				7: {Redirect: safesearch.Redirects(c), Block: safesearch.Blocked(c), Search: true},
			})
			listedCase{client: listedKid, name: "alpha.duckduckgo.com", answer: "0.0.0.0 10",
				reason: "Blocked: search engine without safe search",
				want: event.Event{Result: event.AdBlocked, SafeSearch: true, ListID: tc.listID,
					Rule: "alpha.duckduckgo.com"},
				asked: []string{"engines alpha.duckduckgo.com"}}.run(t, s, f, events)
			listedCase{client: listedKid, name: "beta.duckduckgo.com", answer: upstreamsAnswer,
				want:  event.Event{Result: event.Allowed, Upstream: true},
				asked: []string{"engines beta.duckduckgo.com"}}.run(t, s, f, events)
		})
	}
}

// A whole top-level domain and a redirected name itself are too wide as well, and a list of resolvers is none of engines.
func TestListedEngine(t *testing.T) {
	_, f := listedServer(t, "||resolver.example^", "||com^\n||www.bing.com^\n||engine.example^")
	for name, rule := range map[string]string{
		"a.engine.example":     "engine.example",
		"shop.com":             "",
		"www.bing.com":         "",
		"dns.resolver.example": "",
	} {
		if v := ListedEngine(f, name); v.Rule != rule || v.Blocked != (rule != "") {
			t.Errorf("%s = %+v, want the rule %q", name, v, rule)
		}
	}
}

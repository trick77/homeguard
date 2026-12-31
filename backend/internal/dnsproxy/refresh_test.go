package dnsproxy

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
)

// numbered answers its nth call with 192.0.2.n. While gate is set, a call waits for it to close or its context to end.
type numbered struct {
	calls atomic.Int32
	down  atomic.Bool
	empty atomic.Bool // the name exists without a record of the type
	gate  chan struct{}
	asked chan struct{} // gets one per call that waits
}

func (*numbered) String() string  { return "numbered" }
func (*numbered) Address() string { return "numbered" }
func (*numbered) Encrypted() bool { return false }

func (u *numbered) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	n := u.calls.Add(1)
	if u.gate != nil {
		u.asked <- struct{}{}
		select {
		case <-u.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if u.down.Load() {
		return broken(q)
	}
	m := new(dns.Msg).SetReply(q)
	if u.empty.Load() {
		h := dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}
		m.Ns = []dns.RR{&dns.SOA{Hdr: h, Ns: "ns.example.", Mbox: "root.example.", Minttl: 60}}
		return m, nil
	}
	h := dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}
	if q.Question[0].Qtype == dns.TypeAAAA {
		h.Rrtype = dns.TypeAAAA
		m.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP(fmt.Sprintf("2001:db8::%d", n))}}
		return m, nil
	}
	m.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(192, 0, 2, byte(n))}}
	return m, nil
}

func (u *numbered) hold() {
	u.gate, u.asked = make(chan struct{}), make(chan struct{}, 1000)
}

func optimistic(up Upstream, m matcher, change ...func(*Options)) *Server {
	s := newTestServer(up, m, change...)
	s.SetCache(CacheOptions{Size: 100, Optimistic: true})
	return s
}

// first is the address and TTL of m's first record.
func first(m *dns.Msg) string {
	if m == nil || len(m.Answer) == 0 {
		return "none"
	}
	return fmt.Sprint(firstAddr(m), " ", m.Answer[0].Header().Ttl)
}

func wantAnswer(t *testing.T, what string, m *dns.Msg, want string) {
	t.Helper()
	if got := first(m); got != want {
		t.Errorf("%s = %s, want %s", what, got, want)
	}
}

func TestOptimistic_oneRefreshForManyQueries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &numbered{}
		s := optimistic(up, nil)
		wantAnswer(t, "first", ask(s, query("a.example.")), "192.0.2.1 60")
		time.Sleep(time.Minute)
		up.hold()
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() { wantAnswer(t, "stale", ask(s, query("a.example.")), "192.0.2.1 10") })
		}
		wg.Wait()
		synctest.Wait() // the refresh waits at the gate
		if n := up.calls.Load(); n != 2 {
			t.Errorf("upstream calls = %d, want the first and one refresh", n)
		}
		close(up.gate)
		synctest.Wait()
		wantAnswer(t, "refreshed", ask(s, query("a.example.")), "192.0.2.2 60")
		if st := s.Stats(); st.Cached != 21 || st.ServedStale != 20 || st.Refreshed != 1 || up.calls.Load() != 2 {
			t.Errorf("stats = %+v after %d calls", st, up.calls.Load())
		}
	})
}

func TestOptimistic_offAsksAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestServer(&numbered{}, nil)
		ask(s, query("a.example."))
		time.Sleep(time.Minute)
		wantAnswer(t, "expired", ask(s, query("a.example.")), "192.0.2.2 60")
	})
}

func TestOptimistic_failedRefreshKeepsTheAnswerForHours(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &numbered{}
		s := optimistic(up, nil)
		ask(s, query("a.example."))
		up.down.Store(true)
		time.Sleep(time.Minute + maxStale - time.Second)
		for i := range 2 { // the failure frees the way for another try
			wantAnswer(t, "stale", ask(s, query("a.example.")), "192.0.2.1 10")
			synctest.Wait()
			n := uint64(i + 1) //nolint:gosec // 1 or 2
			if st := s.Stats(); st.Failed != n || st.ServedStale != n || st.Refreshed != 0 {
				t.Errorf("stats = %+v, want %d failures", st, i+1)
			}
		}
		time.Sleep(time.Second)
		if m := ask(s, query("a.example.")); m.Rcode != dns.RcodeServerFailure {
			t.Errorf("12 h after its expiry = %v", m)
		}
	})
}

func TestOptimistic_noDataGoesStaleToo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &numbered{}
		up.empty.Store(true)
		s := optimistic(up, nil)
		aaaa := func() *dns.Msg { return ask(s, new(dns.Msg).SetQuestion("a.example.", dns.TypeAAAA)) }
		stale := func(what string) {
			t.Helper()
			m := aaaa()
			if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || len(m.Ns) != 1 || m.Ns[0].Header().Ttl != staleTTL {
				t.Errorf("%s = %v, want no data for %d s", what, m, staleTTL)
			}
		}
		aaaa()
		time.Sleep(time.Minute)
		up.down.Store(true)
		stale("while the upstream is down")
		synctest.Wait()
		up.down.Store(false)
		up.empty.Store(false)
		stale("once the name has a record")
		synctest.Wait()
		wantAnswer(t, "refreshed", aaaa(), "2001:db8::3 60")
		if st := s.Stats(); st.ServedStale != 2 || st.Refreshed != 1 || up.calls.Load() != 3 {
			t.Errorf("stats = %+v after %d calls", st, up.calls.Load())
		}
	})
}

func TestOptimistic_boundedRefreshes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &numbered{}
		s := optimistic(up, nil)
		const names = maxRefreshes + 5
		for i := range names {
			ask(s, query(fmt.Sprintf("n%d.example.", i)))
		}
		time.Sleep(time.Minute)
		up.hold()
		for i := range names {
			if m := ask(s, query(fmt.Sprintf("n%d.example.", i))); seconds(m) != staleTTL*time.Second {
				t.Errorf("name %d = %v, want the stale answer", i, m)
			}
		}
		synctest.Wait()
		if n := up.calls.Load(); n != names+maxRefreshes {
			t.Errorf("%d refreshes, want %d", n-names, maxRefreshes)
		}
		close(up.gate)
		synctest.Wait()
		if n := len(s.cache.refreshing); n != 0 {
			t.Errorf("%d refreshes still noted", n)
		}
	})
}

// The answer comes after the cache was cleared: for a refresh and for a query of a client.
func TestClearCache_answersOnTheirWayDoNotComeBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop func(*Server)
	}{
		{"clear", (*Server).ClearCache},
		{"remove one", func(s *Server) { s.RemoveCacheEntry("a.example", dns.TypeA) }},
		{"remove matching", func(s *Server) { s.RemoveCacheMatching("example") }},
		{"shrink", func(s *Server) {
			s.SetCache(CacheOptions{Optimistic: true})
			s.SetCache(CacheOptions{Size: 100, Optimistic: true})
		}},
	} {
		synctest.Test(t, func(t *testing.T) {
			up := &numbered{}
			s := optimistic(up, nil)
			ask(s, query("a.example."))
			time.Sleep(time.Minute)
			up.hold()
			ask(s, query("a.example."))
			go ask(s, query("b.example."))
			synctest.Wait()
			if n := len(up.asked); n != 2 {
				t.Fatalf("%s: %d queries on their way, want 2", tc.name, n)
			}
			tc.drop(s)
			close(up.gate)
			synctest.Wait()
			if n := s.cache.order.Len(); n != 0 {
				t.Errorf("%s: %d answers came back", tc.name, n)
			}
			if n := s.Stats().Refreshed; n != 0 {
				t.Errorf("%s: %d refreshes counted, none was kept", tc.name, n)
			}
			ask(s, query("a.example."))
			if n := s.cache.order.Len(); n != 1 {
				t.Errorf("%s: %d entries after a new query, want 1", tc.name, n)
			}
		})
	}
}

func TestBlock_blockedMeanwhileNeverComesFromTheCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := records(t, "a.example. 60 IN CNAME b.example.", "b.example. 60 IN A 192.0.2.1")
		lists := matcher{}
		s := optimistic(serial(up), lists)
		for _, age := range []time.Duration{0, time.Minute} { // fresh, then stale
			for _, blocked := range []string{"a.example", "b.example"} {
				s.ClearCache()
				ask(s, query("a.example."))
				time.Sleep(age)
				if m := s.cache.lookup(key{name: "a.example", qtype: dns.TypeA}); m.msg == nil {
					t.Fatal("not in the cache")
				}
				s.cache.refreshed(key{name: "a.example", qtype: dns.TypeA}, false)
				lists[blocked] = filter.Verdict{Blocked: true}
				if m := ask(s, query("a.example.")); firstAddr(m).String() != "0.0.0.0" || len(m.Answer) != 1 {
					t.Errorf("%s blocked, %v old: %v", blocked, age, m)
				}
				synctest.Wait()
				delete(lists, blocked)
			}
		}
	})
}

func TestRun_endsARefreshOnItsWay(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	clock, up := newClock(), &numbered{}
	s := optimistic(up, nil, func(o *Options) { o.Now = clock.now })
	ask(s, query("a.example."))
	clock.add(time.Minute)
	up.hold() // never opened
	ask(s, query("a.example."))
	waittest.Recv(t, "the refresh to ask", up.asked)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, Sockets{UDP: []net.PacketConn{pc}, TCP: []net.Listener{l}}) }()
	cancel()
	if err := waittest.Recv(t, "Run to return", done); err != nil {
		t.Errorf("Run = %v", err)
	}
	if n := len(s.cache.refreshing); n != 0 {
		t.Errorf("Run left %d refreshes behind", n)
	}
	if st := s.Stats(); st.Failed != 0 {
		t.Errorf("stats = %+v, the shutdown counts as a failure", st)
	}
	wantAnswer(t, "after Run", ask(s, query("a.example.")), "192.0.2.1 10")
	if n := len(s.cache.refreshing); n != 0 || up.calls.Load() != 2 {
		t.Errorf("a refresh started after Run: %d noted, %d calls", n, up.calls.Load())
	}
}

// For the race detector: every setting changes while queries are answered.
func TestSettings_changeWhileServing(t *testing.T) {
	clock := newClock()
	s := optimistic(&numbered{}, matcher{"a.example": {Blocked: true}}, func(o *Options) { o.Now = clock.now })
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range 200 {
				ask(s, query(fmt.Sprintf("%c.example.", 'a'+rune(i%5))))
			}
		})
	}
	wg.Go(func() {
		for i := range 200 {
			clock.add(30 * time.Second)
			s.SetPause(clock.now().Add(time.Duration(i%2) * time.Minute))
			s.SetRateLimit(i%3, nil)
			s.SetCache(CacheOptions{Size: i % 4, Optimistic: i%5 != 0})
			s.SetRewrites([]Rewrite{{"b.example", "192.168.1.5"}, {"*.example", "c.example"}}[:i%3])
			s.LookupRewrite("c.example")
			s.SearchCache("example", 3)
			s.RemoveCacheEntry("c.example", dns.TypeA)
			s.RemoveCacheMatching("d.")
			s.ClearCache()
			s.Stats()
			s.TakeCounters()
		}
	})
	wg.Wait()
	s.background.stop()
	if n := len(s.cache.refreshing); n != 0 {
		t.Errorf("%d refreshes still noted", n)
	}
}

// A block ends at the name, a pause lets the whole chain through: the threat in it must not hide behind an ad.
func TestPause_threatBehindAnAd(t *testing.T) {
	ad := filter.Verdict{Blocked: true, Class: filter.Nuisance, ListID: 3, Rule: "ads.example"}
	threat := filter.Verdict{Blocked: true, Class: filter.Threat, ListID: 4, Rule: "evil.example"}
	for _, tc := range []struct {
		what         string
		name, target filter.Verdict
		passed       event.Result
		list         int64
	}{
		{"threat behind an ad", ad, threat, event.ThreatBlocked, 4},
		{"threat behind the owner's rule", filter.Verdict{Blocked: true}, threat, event.ThreatBlocked, 4},
		{"ad behind an ad", ad, filter.Verdict{Blocked: true, Class: filter.Nuisance, ListID: 5}, event.Blocked, 3},
		{"nothing behind an ad", ad, filter.Verdict{}, event.Blocked, 3},
		{"ad behind a threat", threat, ad, event.ThreatBlocked, 4},
	} {
		events, report := reportTo()
		s := newTestServer(records(t, "a.example. 60 IN CNAME b.example.", "b.example. 60 IN A 192.0.2.1"),
			matcher{"a.example": tc.name, "b.example": tc.target}, report)
		s.SetPause(time.Now().Add(time.Hour))
		for _, cached := range []bool{false, true} {
			ask(s, query("a.example."))
			e := nextEvent(t, events)
			if e.Result != event.Allowed || e.Passed != tc.passed || e.ListID != tc.list || e.Cached != cached {
				t.Errorf("%s = %+v", tc.what, e)
			}
		}
	}
}

// The clients ask again once the pause is over, the cache keeps the answer as long as ever.
func TestPause_shortTTL(t *testing.T) {
	clock := newClock()
	up := &fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(q)
		name := q.Question[0].Name
		m.Answer = []dns.RR{rr(t, name+" 600 IN CNAME evil.example."), rr(t, "evil.example. 300 IN A 192.0.2.1")}
		m.Ns = []dns.RR{rr(t, "example. 900 IN NS ns.example.")}
		return m, nil
	}}
	m := matcher{"ads.example": {Blocked: true, Class: filter.Nuisance}, "evil.example": {Blocked: true, Class: filter.Threat}}
	s := newTestServer(up, m, func(o *Options) { o.Now = clock.now })
	s.SetPause(clock.now().Add(time.Hour))
	ttls := func(what, name string, want ...uint32) {
		t.Helper()
		var got []uint32
		r := ask(s, query(name))
		for _, rr := range append(r.Answer, r.Ns...) {
			got = append(got, rr.Header().Ttl)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: TTLs = %v, want %v", what, got, want)
		}
	}
	for _, name := range []string{"ads.example.", "alias.example."} {
		ttls(name, name, 10, 10, 10)
		ttls(name+" from the cache", name, 10, 10, 10)
	}
	clock.add(295 * time.Second)
	ttls("less than that left", "ads.example.", 10, 5, 10)
	delete(m, "evil.example")
	ttls("no longer on a list", "alias.example.", 305, 5, 605)
	if up.calls != 2 {
		t.Errorf("upstream calls = %d, want 2", up.calls)
	}
}

func TestPause(t *testing.T) {
	clock := newClock()
	events, report := reportTo()
	up := &fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(q)
		if name := q.Question[0].Name; strings.HasPrefix(name, "alias.") {
			m.Answer = []dns.RR{rr(t, name+" 60 IN CNAME evil.example."), rr(t, "evil.example. 60 IN A 192.0.2.1")}
		} else {
			m.Answer = []dns.RR{rr(t, name+" 60 IN A 192.0.2.1")}
		}
		return m, nil
	}}
	s := newTestServer(up, matcher{
		"ads.example":  {Blocked: true, Class: filter.Nuisance, ListID: 3, Rule: "ads.example"},
		"evil.example": {Blocked: true, Class: filter.Threat, ListID: 4, Rule: "evil.example"},
		"own.example":  {Blocked: true, Rule: "own.example"},
	}, report, func(o *Options) { o.Now = clock.now })

	type want struct {
		blocked event.Result
		list    int64
		rule    string
	}
	names := map[string]want{
		"ads.example.":   {event.Blocked, 3, "ads.example"},
		"evil.example.":  {event.ThreatBlocked, 4, "evil.example"},
		"own.example.":   {event.Blocked, 0, "own.example"},
		"alias.example.": {event.ThreatBlocked, 4, "evil.example"},
		"fine.example.":  {},
	}
	check := func(when string, paused bool) {
		t.Helper()
		before := s.Stats().Blocked
		for name, w := range names {
			result, passed, addr := w.blocked, event.Result(""), "0.0.0.0"
			if paused || w.blocked == "" {
				result, passed, addr = event.Allowed, w.blocked, "192.0.2.1"
			}
			m := ask(s, query(name))
			e := nextEvent(t, events)
			if firstAddr(m).String() != addr {
				t.Errorf("%s: %s = %v, want %s", when, name, m, addr)
			}
			if e.Result != result || e.Passed != passed || e.ListID != w.list || e.Rule != w.rule {
				t.Errorf("%s: %s reported as %+v", when, name, e)
			}
		}
		wantBlocked := before
		if !paused {
			wantBlocked += 4
		}
		if got := s.Stats().Blocked; got != wantBlocked {
			t.Errorf("%s: blocked = %d, want %d", when, got, wantBlocked)
		}
	}
	check("before", false)
	s.SetPause(clock.now().Add(time.Hour))
	check("paused", true)
	clock.add(time.Hour - time.Nanosecond)
	check("at the end", true)
	clock.add(time.Nanosecond)
	check("over", false)
	s.SetPause(clock.now().Add(time.Hour))
	check("paused again", true)
	s.SetPause(time.Time{})
	check("ended", false)
}

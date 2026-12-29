package dnsproxy

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/filter"
)

// manual is an upstream whose every call waits for its own answer.
type manual struct{ calls chan manualCall }

type manualCall struct {
	q       *dns.Msg
	records chan []string // nil: the call fails
}

func newManual() *manual { return &manual{make(chan manualCall, 100)} } // more than any test asks

func (*manual) String() string  { return "manual" }
func (*manual) Address() string { return "manual" }
func (*manual) Encrypted() bool { return false }

func (u *manual) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	c := manualCall{q, make(chan []string, 1)}
	u.calls <- c
	var records []string
	select {
	case records = <-c.records:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if records == nil {
		return broken(q)
	}
	m := new(dns.Msg).SetReply(q)
	for _, r := range records {
		rr, err := dns.NewRR(r)
		if err != nil {
			return nil, err
		}
		m.Answer = append(m.Answer, rr)
	}
	return m, nil
}

// next is the call that comes next.
func (u *manual) next(t *testing.T) manualCall {
	t.Helper()
	return waittest.Recv(t, "the upstream to be asked", u.calls)
}

// wantIdle checks that no call came beyond those taken, once everything that runs waits.
func (u *manual) wantIdle(t *testing.T) {
	t.Helper()
	synctest.Wait()
	if n := len(u.calls); n != 0 {
		t.Errorf("the upstream was asked %d times more", n)
	}
}

func (c manualCall) answer(ip string) { c.records <- []string{c.q.Question[0].Name + " 60 IN A " + ip} }
func (c manualCall) fail()            { c.records <- nil }

// asking asks s in the background.
func asking(s *Server, q *dns.Msg) <-chan *dns.Msg {
	answer := make(chan *dns.Msg, 1)
	go func() { answer <- ask(s, q) }()
	return answer
}

// wantJoined checks how many queries each flight has, in any order, once everything that runs waits.
func wantJoined(t *testing.T, s *Server, want ...int) {
	t.Helper()
	synctest.Wait()
	s.flights.mu.Lock()
	defer s.flights.mu.Unlock()
	left := map[int]int{}
	for _, n := range want {
		left[n]++
	}
	for _, f := range s.flights.byKey {
		left[f.joined]--
	}
	for n, diff := range left {
		if diff != 0 {
			t.Fatalf("%d flights, want them joined by %v: %+d of %d", len(s.flights.byKey), want, -diff, n)
		}
	}
}

func wantServfail(t *testing.T, what string, m *dns.Msg) {
	t.Helper()
	if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
		t.Errorf("%s = %v, want SERVFAIL", what, m)
	}
}

func logTo(b *bytes.Buffer) func(*Options) {
	return func(o *Options) { o.Log = slog.New(slog.NewTextHandler(b, nil)) }
}

func TestFlight_oneRequestForAHerd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const herd = 50
		up := newManual()
		events, report := reportTo()
		s := newTestServer(up, nil, report)
		var answers []<-chan *dns.Msg
		for i := range uint16(herd) {
			q := query("a.example.")
			q.Id = i
			answers = append(answers, asking(s, q))
		}
		c := up.next(t)
		wantJoined(t, s, herd)
		c.records <- []string{"a.example. 60 IN CNAME b.example.", "b.example. 60 IN A 192.0.2.1"}

		msgs, rrs := map[*dns.Msg]bool{}, map[dns.RR]bool{}
		own := func(m *dns.Msg) {
			if msgs[m] {
				t.Error("two queries share a message")
			}
			msgs[m] = true
			for _, r := range m.Answer {
				if rrs[r] {
					t.Errorf("two messages share %v", r)
				}
				rrs[r] = true
			}
		}
		for i, a := range answers {
			m := waittest.Recv(t, "an answer", a)
			if int(m.Id) != i || len(m.Answer) != 2 || firstAddr(m).String() != "192.0.2.1" {
				t.Errorf("answer %d = %v", i, m)
			}
			own(m)
			if e := nextEvent(t, events); e.Cached || !e.Upstream {
				t.Errorf("event = %+v, want it from the upstream", e)
			}
		}
		own(s.cache.order.Front().Value.(*entry).msg)
		up.wantIdle(t)
		wantJoined(t, s)
		if got, want := s.Stats(), (Stats{Queries: herd, CacheEntries: 1, CacheSize: 100}); got != want {
			t.Errorf("stats = %+v, want %+v", got, want)
		}
	})
}

// A query misses the cache, and by the time it looks for a flight the one it could have joined is over.
func TestFlight_endsBetweenMissAndJoin(t *testing.T) {
	for _, stale := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			clock, up := newClock(), newManual()
			events, report := reportTo()
			s := optimistic(up, nil, report, func(o *Options) { o.Now = clock.now })
			first := asking(s, query("a.example."))
			c := up.next(t)
			wantJoined(t, s, 1)

			missed, goOn := make(chan struct{}), make(chan struct{})
			s.flights.joining = func() { close(missed); <-goOn }
			second := asking(s, query("a.example."))
			waittest.Done(t, "the second query to miss the cache", missed)
			c.answer("192.0.2.1")
			wantAnswer(t, "first", waittest.Recv(t, "the first answer", first), "192.0.2.1 60")
			nextEvent(t, events)
			wantJoined(t, s)
			want := "192.0.2.1 60"
			if stale {
				clock.add(time.Minute)
				want = "192.0.2.1 10"
			}
			close(goOn)
			wantAnswer(t, "second", waittest.Recv(t, "the second answer", second), want)
			if e := nextEvent(t, events); !e.Cached || e.Upstream {
				t.Errorf("event = %+v, want it from the cache", e)
			}
			if n := s.Stats().Cached; n != 1 {
				t.Errorf("%d queries counted as cached, want 1", n)
			}
			s.flights.joining = nil
			if stale { // whoever finds it stale has to refresh it
				up.next(t).answer("192.0.2.2")
				synctest.Wait()
				wantAnswer(t, "refreshed", ask(s, query("a.example.")), "192.0.2.2 60")
			}
			up.wantIdle(t)
			wantJoined(t, s)
			if n := len(s.cache.refreshing); n != 0 {
				t.Errorf("%d refreshes still noted", n)
			}
		})
	}
}

// The first packet to the upstream is lost, the client asks again.
func TestFlight_retryAsksAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := newManual()
		s := newTestServer(up, nil)
		first := asking(s, query("a.example."))
		lost := up.next(t)
		time.Sleep(joinable)
		retry := asking(s, query("a.example."))
		c := up.next(t)
		wantJoined(t, s, 1) // the old one is not in the table any more
		c.answer("192.0.2.2")
		wantAnswer(t, "retry", waittest.Recv(t, "the retry's answer", retry), "192.0.2.2 60")
		wantJoined(t, s)
		if len(first) != 0 {
			t.Error("the first query ended with the retry")
		}
		wantAnswer(t, "cached", ask(s, query("a.example.")), "192.0.2.2 60")

		lost.answer("192.0.2.1")
		wantAnswer(t, "first", waittest.Recv(t, "the first answer", first), "192.0.2.1 60")
		wantAnswer(t, "cached later", ask(s, query("a.example.")), "192.0.2.1 60")
		up.wantIdle(t)
		wantJoined(t, s)
	})
}

func TestFlight_joinedWhileYoung(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := newManual()
		s := newTestServer(up, nil)
		first := asking(s, query("a.example."))
		c := up.next(t)
		time.Sleep(joinable - time.Nanosecond)
		second := asking(s, query("a.example."))
		wantJoined(t, s, 2)
		up.wantIdle(t)
		c.answer("192.0.2.1")
		wantAnswer(t, "first", waittest.Recv(t, "the first answer", first), "192.0.2.1 60")
		wantAnswer(t, "second", waittest.Recv(t, "the second answer", second), "192.0.2.1 60")
		wantJoined(t, s)
	})
}

// A replaced flight ends before its successor, which has to stay in the table.
func TestFlight_replacedLeavesItsSuccessor(t *testing.T) {
	for _, fails := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			up := newManual()
			s := newTestServer(up, nil)
			first := asking(s, query("a.example."))
			old := up.next(t)
			time.Sleep(joinable)
			second := asking(s, query("a.example."))
			c := up.next(t)
			if fails {
				old.fail()
				wantServfail(t, "first", waittest.Recv(t, "the first query to fail", first))
			} else {
				old.records <- []string{"a.example. 0 IN A 192.0.2.1"} // not cached: the third query needs the flight
				wantAnswer(t, "first", waittest.Recv(t, "the first answer", first), "192.0.2.1 0")
			}
			wantJoined(t, s, 1)
			third := asking(s, query("a.example."))
			wantJoined(t, s, 2)
			up.wantIdle(t)
			c.answer("192.0.2.2")
			wantAnswer(t, "second", waittest.Recv(t, "the second answer", second), "192.0.2.2 60")
			wantAnswer(t, "third", waittest.Recv(t, "the third answer", third), "192.0.2.2 60")
			wantJoined(t, s)
		})
	}
}

func TestFlight_onlyTheSameQuestion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := newManual()
		s := newTestServer(up, nil)
		variants := []func(*dns.Msg){
			func(*dns.Msg) {},
			func(q *dns.Msg) { q.SetEdns0(ednsSize, true) },
			func(q *dns.Msg) { q.CheckingDisabled = true },
			func(q *dns.Msg) { q.AuthenticatedData = true },
			func(q *dns.Msg) { q.Question[0].Qtype = dns.TypeAAAA },
			func(q *dns.Msg) { q.Question[0].Name = "b.example." },
		}
		addrs := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"}
		var (
			calls   []manualCall
			answers [][2]<-chan *dns.Msg
		)
		for _, change := range variants {
			one, two := query("a.example."), query("A.Example.")
			change(one)
			change(two)
			answers = append(answers, [2]<-chan *dns.Msg{asking(s, one), asking(s, two)})
			calls = append(calls, up.next(t))
		}
		up.wantIdle(t)
		wantJoined(t, s, 2, 2, 2, 2, 2, 2)
		for i, c := range calls {
			c.answer(addrs[i])
		}
		for i, pair := range answers {
			for _, a := range pair {
				wantAnswer(t, "answer", waittest.Recv(t, "an answer", a), addrs[i]+" 60")
			}
		}
		wantJoined(t, s)
	})
}

// Who asks after the answers were forgotten gets none that was asked for before, neither from the flight nor later.
func TestFlight_notJoinedOnceTheCacheForgot(t *testing.T) {
	for name, forget := range map[string]func(*Server){
		"clear":           (*Server).ClearCache,
		"remove one":      func(s *Server) { s.RemoveCacheEntry("a.example", dns.TypeA) },
		"remove matching": func(s *Server) { s.RemoveCacheMatching("example") },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				up := newManual()
				s := newTestServer(up, nil)
				before := asking(s, query("a.example."))
				old := up.next(t)
				forget(s)
				after := asking(s, query("a.example."))
				fresh := up.next(t) // while the old one still waits
				wantJoined(t, s, 1, 1)

				old.answer("192.0.2.1")
				wantAnswer(t, "before", waittest.Recv(t, "the old answer", before), "192.0.2.1 60")
				wantJoined(t, s, 1)
				if len(after) != 0 {
					t.Error("the old answer went to the query after")
				}
				if n := s.cache.order.Len(); n != 0 {
					t.Errorf("%d answers in the cache, want the old one kept out", n)
				}
				fresh.fail()
				wantServfail(t, "after", waittest.Recv(t, "the failure", after))

				again := asking(s, query("a.example."))
				up.next(t).answer("192.0.2.3")
				wantAnswer(t, "again", waittest.Recv(t, "the new answer", again), "192.0.2.3 60")
				wantJoined(t, s)
			})
		})
	}
}

func TestFlight_notJoinedOnceTheUpstreamsChanged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one, two := newManual(), newManual()
		s := newTestServer(one, nil)
		before := asking(s, query("a.example."))
		old := one.next(t)
		s.SetUpstreams([]Upstream{two})
		after := asking(s, query("a.example."))
		fresh := two.next(t)
		wantJoined(t, s, 1, 1)
		fresh.answer("192.0.2.2")
		wantAnswer(t, "after", waittest.Recv(t, "the new upstream's answer", after), "192.0.2.2 60")
		old.answer("192.0.2.1")
		wantAnswer(t, "before", waittest.Recv(t, "the old upstream's answer", before), "192.0.2.1 60")
		one.wantIdle(t)
		two.wantIdle(t)
		wantJoined(t, s)
	})
}

func TestFlight_failsForAll(t *testing.T) {
	const herd = 5
	for _, tc := range []struct {
		name   string
		failed uint64
	}{
		{"a.example.", herd},
		{"nas.home.arpa.", 0}, // a router that is away is no gap in the protection
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var log bytes.Buffer
				up := newManual()
				events, report := reportTo()
				s := newTestServer(up, nil, report, logTo(&log), func(o *Options) {
					o.Local = Local{Domains: []string{"home.arpa"}, Upstream: up}
				})
				var answers []<-chan *dns.Msg
				for range herd {
					answers = append(answers, asking(s, query(tc.name)))
				}
				c := up.next(t)
				wantJoined(t, s, herd)
				c.fail()
				for _, a := range answers {
					wantServfail(t, "answer", waittest.Recv(t, "an answer", a))
					if e := nextEvent(t, events); e.Cached || !e.Upstream {
						t.Errorf("event = %+v, want an upstream asked", e)
					}
				}
				wantJoined(t, s)
				if n := s.Stats().Failed; n != tc.failed {
					t.Errorf("failed = %d, want %d", n, tc.failed)
				}
				if n := strings.Count(log.String(), "no upstream answered"); n != 1 {
					t.Errorf("%d warnings, want 1:\n%s", n, log.String())
				}
				next := asking(s, query(tc.name))
				up.next(t).answer("192.0.2.2")
				wantAnswer(t, "next", waittest.Recv(t, "the next answer", next), "192.0.2.2 60")
				wantJoined(t, s)
			})
		})
	}
}

// One query's time is up while the flight goes on: it came first, but took long until it asked.
func TestFlight_goesOnAfterATimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const slow, quick, before = "192.168.1.20", "192.168.1.21", 3 * time.Second
		var log bytes.Buffer
		up := newManual()
		s := newTestServer(up, nil, logTo(&log), func(o *Options) {
			o.Upstreams = []Upstream{up, up} // the second one is asked when the slow query gives up
			o.Policy = func(client netip.Addr) int64 {
				if client.String() == slow {
					time.Sleep(before)
				}
				return filter.DefaultPolicy
			}
		})
		from := func(client string) <-chan *dns.Msg {
			answer := make(chan *dns.Msg, 1)
			go func() {
				r := &recorder{addr: udp(client)}
				s.ServeDNS(r, query("a.example."))
				answer <- r.msg
			}()
			return answer
		}
		arrived := time.Now()
		first := from(slow)
		up.next(t)
		time.Sleep(joinable / 2)
		second := from(quick)
		wantJoined(t, s, 2)
		wantServfail(t, "slow", waittest.Recv(t, "the slow query to give up", first))
		if took := time.Since(arrived); took != queryTimeout {
			t.Errorf("gave up after %v, want %v", took, queryTimeout)
		}
		c := up.next(t)
		wantJoined(t, s, 2)
		if len(second) != 0 {
			t.Error("the quick query ended with the slow one")
		}
		c.answer("192.0.2.1")
		wantAnswer(t, "quick", waittest.Recv(t, "the quick query's answer", second), "192.0.2.1 60")
		wantAnswer(t, "next", waittest.Recv(t, "the next answer", from(quick)), "192.0.2.1 60")
		up.wantIdle(t)
		wantJoined(t, s)
		if st := s.Stats(); st.Failed != 1 || st.Cached != 1 {
			t.Errorf("stats = %+v, want one failed and one cached", st)
		}
		if strings.Contains(log.String(), "no upstream answered") {
			t.Errorf("a warning although one answered:\n%s", log.String())
		}
	})
}

// The query that started the flight is cancelled, another one waits on.
func TestFlight_goesOnAfterACancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := newManual()
		s := newTestServer(up, nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		conn, err := s.Resolver().Dial(ctx, "udp", "")
		if err != nil {
			t.Fatal(err)
		}
		internal := &dns.Conn{Conn: conn}
		defer func() { _ = internal.Close() }()
		if err := internal.WriteMsg(query("a.example.")); err != nil {
			t.Fatal(err)
		}
		c := up.next(t)
		client := asking(s, query("a.example."))
		wantJoined(t, s, 2)
		cancel()
		m, err := internal.ReadMsg()
		if err != nil {
			t.Fatal(err)
		}
		wantServfail(t, "cancelled", m)
		wantJoined(t, s, 2)
		if len(client) != 0 {
			t.Error("the client's query ended with the cancelled one")
		}
		c.answer("192.0.2.1")
		wantAnswer(t, "client", waittest.Recv(t, "the client's answer", client), "192.0.2.1 60")
		wantAnswer(t, "next", ask(s, query("a.example.")), "192.0.2.1 60")
		up.wantIdle(t)
		wantJoined(t, s)
	})
}

func TestFlight_endsWithTheShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		up := newManual()
		events, report := reportTo()
		s := newTestServer(up, nil, report, logTo(&log))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx, Sockets{}) }()
		one, two := asking(s, query("a.example.")), asking(s, query("a.example."))
		up.next(t) // never answered
		wantJoined(t, s, 2)
		cancelled := time.Now()
		cancel()
		if err := waittest.Recv(t, "Run to return", done); err != nil {
			t.Errorf("Run = %v", err)
		}
		wantServfail(t, "one", waittest.Recv(t, "the first query to end", one))
		wantServfail(t, "two", waittest.Recv(t, "the second query to end", two))
		nextEvent(t, events)
		nextEvent(t, events)

		wantServfail(t, "after Run", ask(s, query("a.example.")))
		if e := nextEvent(t, events); e.Upstream || e.Cached {
			t.Errorf("event = %+v, nobody was asked", e)
		}
		if took := time.Since(cancelled); took != 0 {
			t.Errorf("all that took %v, want it at once", took)
		}
		up.wantIdle(t)
		wantJoined(t, s)
		if n := s.Stats().Failed; n != 0 || log.Len() != 0 {
			t.Errorf("failed = %d, log = %q: the shutdown says nothing about the upstream", n, log.String())
		}
	})
}

package dnsproxy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

// timed is an upstream that takes a while, then answers or fails.
type timed struct {
	name string
	took time.Duration
	fn   func(*dns.Msg) (*dns.Msg, error)
}

func (u *timed) String() string  { return u.name }
func (u *timed) Address() string { return u.name }
func (*timed) Encrypted() bool   { return false }

func (u *timed) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	time.Sleep(u.took)
	return u.fn(q)
}

func TestTakeCounters_upstreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one := &timed{"one", 12*time.Millisecond + 900*time.Microsecond, reply(dns.RcodeSuccess)}
		two := &timed{"two", 30 * time.Millisecond, reply(dns.RcodeSuccess)}
		s := newTestServer(nil, nil, func(o *Options) {
			o.Upstreams = []Upstream{one, two}
			o.Local = Local{Domains: []string{"home.arpa"}, Upstream: &timed{"local", 0, reply(dns.RcodeSuccess)}}
		})
		check := func(what string, want ...UpstreamCounters) {
			t.Helper()
			if got := s.TakeCounters().Upstreams; !reflect.DeepEqual(got, want) {
				t.Errorf("%s = %+v, want %+v", what, got, want)
			}
		}
		check("at the start")
		ask(s, query("nas.home.arpa."))
		check("only the local one asked")

		ask(s, query("a.example.")) // without a SOA not cached
		ask(s, query("a.example."))
		check("answered", UpstreamCounters{"one", 2, 0, map[int]uint64{12: 2}})
		check("taken")

		one.fn = broken
		ask(s, query("a.example."))
		check("the second stands in",
			UpstreamCounters{"one", 1, 1, map[int]uint64{}}, UpstreamCounters{"two", 1, 0, map[int]uint64{30: 1}})

		one.fn = func(_ *dns.Msg) (*dns.Msg, error) { return new(dns.Msg).SetReply(query("other.example.")), nil }
		ask(s, query("a.example."))
		check("an answer to another question is a failure",
			UpstreamCounters{"one", 1, 1, map[int]uint64{}}, UpstreamCounters{"two", 1, 0, map[int]uint64{30: 1}})

		refusals := []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented, dns.RcodeFormatError}
		for _, rcode := range refusals {
			one.fn = reply(rcode)
			ask(s, query("a.example."))
			check(dns.RcodeToString[rcode]+" is a failure",
				UpstreamCounters{"one", 1, 1, map[int]uint64{}}, UpstreamCounters{"two", 1, 0, map[int]uint64{30: 1}})
		}
		one.fn = reply(dns.RcodeNameError)
		ask(s, query("a.example."))
		check("no such name is an answer", UpstreamCounters{"one", 1, 0, map[int]uint64{12: 1}})
	})
}

// Neither what was counted before SetUpstreams nor what is under way during it is lost.
func TestTakeCounters_acrossSetUpstreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one := &timed{"one", 12 * time.Millisecond, reply(dns.RcodeSuccess)}
		s := newTestServer(one, nil)
		ask(s, query("a.example."))
		done := make(chan struct{})
		go func() { defer close(done); ask(s, query("a.example.")) }()
		synctest.Wait() // it is at the old upstream
		s.SetUpstreams([]Upstream{&timed{"two", 30 * time.Millisecond, reply(dns.RcodeSuccess)}})
		ask(s, query("a.example."))
		<-done
		want := []UpstreamCounters{{"one", 2, 0, map[int]uint64{12: 2}}, {"two", 1, 0, map[int]uint64{30: 1}}}
		if got := s.TakeCounters().Upstreams; !reflect.DeepEqual(got, want) {
			t.Errorf("counted %+v, want %+v", got, want)
		}
	})
}

// What the end of the query cut off is not the upstream's failure, and the next one is not asked any more.
func TestExchange_endOfTheQuery(t *testing.T) {
	const total = attemptTimeout + time.Second
	for _, tc := range []struct {
		what   string
		second Upstream // still busy at the end
		cancel bool
		want   error
	}{
		{"timeout", slowUpstream{}, false, context.DeadlineExceeded},
		{"timeout, the connection's comes first", &timed{"two", time.Second, broken}, false, context.DeadlineExceeded},
		{"shutdown", slowUpstream{}, true, context.Canceled},
	} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			if tc.cancel {
				time.AfterFunc(total, cancel)
			} else {
				ctx, cancel = context.WithTimeout(ctx, total)
			}
			defer cancel()
			third := &fake{fn: reply(dns.RcodeSuccess)}
			p := newPool(slowUpstream{}, tc.second, third)
			p.count = &attempts{}
			if m, err := p.Exchange(ctx, query("a.example.")); !errors.Is(err, tc.want) {
				t.Errorf("%s: answer = %v, %v, want %v", tc.what, m, err, tc.want)
			}
			if third.calls != 0 {
				t.Errorf("%s: the third was asked", tc.what)
			}
			want := []UpstreamCounters{{"slow", 1, 1, map[int]uint64{}}}
			if got := p.count.take(); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: counted %+v, want only the first one's failure %+v", tc.what, got, want)
			}
			if m, err := p.Exchange(ctx, query("a.example.")); !errors.Is(err, tc.want) || p.count.take() != nil {
				t.Errorf("%s: after the end = %v, %v, want %v and nothing counted", tc.what, m, err, tc.want)
			}
		})
	}
}

func TestAttempts_longOnesShareAPlace(t *testing.T) {
	a := &attempts{}
	for _, took := range []time.Duration{5 * time.Second, 5001 * time.Millisecond, time.Minute} {
		a.add(&fake{}, took, true)
	}
	if got := a.take()[0].Millis; !maps.Equal(got, map[int]uint64{5000: 1, 5001: 2}) {
		t.Errorf("millis = %v", got)
	}
}

func TestTakeCounters_limitedClients(t *testing.T) {
	s, _ := limitedServer(t, 1)
	answered(s, udp("192.168.1.20"), 5)
	answered(s, udp("192.168.1.21"), 4)
	answered(s, udp("192.168.1.22"), 3)
	one, two := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("192.168.1.21")
	if got := s.TakeCounters().Limited; !maps.Equal(got, map[netip.Addr]uint64{one: 2, two: 1}) {
		t.Errorf("limited = %v", got)
	}
	answered(s, udp("192.168.1.21"), 1)
	if got := s.TakeCounters().Limited; !maps.Equal(got, map[netip.Addr]uint64{two: 1}) {
		t.Errorf("limited since = %v", got)
	}
	if n := s.Stats().Limited; n != 4 {
		t.Errorf("stats count %d, want all 4", n)
	}
}

func TestTakeCounters_boundedClients(t *testing.T) {
	s, _ := limitedServer(t, 1)
	const more = 5
	a := netip.MustParseAddr("10.0.0.1")
	first := a
	for range maxLimitedClients + more {
		answered(s, udp(a.String()), 4)
		a = a.Next()
	}
	answered(s, udp(first.String()), 1) // known: still counted by itself
	got := s.TakeCounters().Limited
	if len(got) != maxLimitedClients+1 || got[netip.Addr{}] != more || got[first] != 2 {
		t.Errorf("%d clients, %d for the rest, %d for the first", len(got), got[netip.Addr{}], got[first])
	}
}

// Whatever is counted while someone takes is in this take or the next.
func TestTakeCounters_losesNothing(t *testing.T) {
	clock := newClock()
	s := newTestServer(serial(&fake{fn: reply(dns.RcodeSuccess)}), nil, func(o *Options) { o.Now = clock.now })
	s.SetRateLimit(10, nil)
	const askers, each = 4, 200
	var asking, taking sync.WaitGroup
	for a := range askers {
		asking.Go(func() {
			for range each {
				ask(s, query(fmt.Sprintf("n%d.example.", a))) // each its own name: the same one would share requests
			}
		})
	}
	var queries, limited uint64
	take := func() {
		c := s.TakeCounters()
		for _, u := range c.Upstreams {
			queries += u.Queries
		}
		for _, n := range c.Limited {
			limited += n
		}
	}
	done := make(chan struct{})
	taking.Go(func() {
		for {
			take()
			select {
			case <-done:
				return
			default:
			}
		}
	})
	asking.Wait()
	close(done)
	taking.Wait()
	take()
	if queries != 30 || limited != askers*each-30 {
		t.Errorf("asked, limited = %d, %d, want 30, %d", queries, limited, askers*each-30)
	}
}

package dnsproxy

import (
	"bytes"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// clock is a time that only moves by hand.
type clock struct {
	mu sync.Mutex
	at time.Time
}

func newClock() *clock { return &clock{at: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

// answered is how many of n queries from a got an answer.
func answered(s *Server, a net.Addr, n int) int {
	got := 0
	for range n {
		r := &recorder{addr: a}
		s.ServeDNS(r, query("a.example."))
		if r.msg != nil {
			got++
		}
	}
	return got
}

func limitedServer(t *testing.T, perSecond int, exempt ...netip.Prefix) (*Server, *clock) {
	t.Helper()
	c := newClock()
	s := newTestServer(records(t, "a.example. 60 IN A 192.0.2.1"), nil, func(o *Options) { o.Now = c.now })
	s.SetRateLimit(perSecond, exempt)
	return s, c
}

func TestRateLimit_burstThenSustained(t *testing.T) {
	for _, perSecond := range []int{1, 7, 20, 1000} {
		s, clock := limitedServer(t, perSecond)
		client := udp("192.168.1.20")
		if got := answered(s, client, 4*perSecond); got != 3*perSecond {
			t.Errorf("%d/s: burst of %d, want %d", perSecond, got, 3*perSecond)
		}
		for range 5 {
			clock.add(time.Second)
			if got := answered(s, client, 2*perSecond); got != perSecond {
				t.Errorf("%d/s: %d a second later, want %d", perSecond, got, perSecond)
			}
		}
		clock.add(time.Hour)
		if got := answered(s, client, 4*perSecond); got != 3*perSecond {
			t.Errorf("%d/s: burst of %d after a rest, want %d", perSecond, got, 3*perSecond)
		}
	}
}

func TestRateLimit_perClient(t *testing.T) {
	s, _ := limitedServer(t, 2, netip.MustParsePrefix("10.1.0.0/16"))
	tcp := &net.TCPAddr{IP: net.IPv4(192, 168, 1, 20), Port: 5000}
	if got := answered(s, udp("192.168.1.20"), 4) + answered(s, udp("::ffff:192.168.1.20"), 1) + answered(s, tcp, 4); got != 6 {
		t.Errorf("one client got %d answers over UDP and TCP, want 6", got)
	}
	for ip, want := range map[string]int{
		"192.168.1.21": 6, "10.1.2.3": 20, "::ffff:10.1.2.4": 20, "10.2.0.1": 6, "127.0.0.1": 20, "::1": 20,
	} {
		if got := answered(s, udp(ip), 20); got != want {
			t.Errorf("%s got %d answers, want %d", ip, got, want)
		}
	}
}

func TestRateLimit_offAndChanged(t *testing.T) {
	s, _ := limitedServer(t, 0)
	client := udp("192.168.1.20")
	if got := answered(s, client, 1000); got != 1000 {
		t.Errorf("without a limit %d of 1000", got)
	}
	s.SetRateLimit(1, nil)
	if got := answered(s, client, 10); got != 3 {
		t.Errorf("limit 1: %d, want 3", got)
	}
	s.SetRateLimit(2, nil)
	if got := answered(s, client, 10); got != 6 {
		t.Errorf("limit 2: %d, want a new bucket of 6", got)
	}
	s.SetRateLimit(0, nil)
	if got := answered(s, client, 10); got != 10 {
		t.Errorf("switched off: %d of 10", got)
	}
}

func TestRateLimit_countsLogsAndReportsNoEvent(t *testing.T) {
	clock, events := newClock(), 0
	var logged bytes.Buffer
	ch, report := reportTo()
	s := newTestServer(records(t), nil, report, func(o *Options) {
		o.Now, o.Log = clock.now, slog.New(slog.NewTextHandler(&logged, nil))
	})
	if st := s.Stats(); st != (Stats{CacheSize: 100}) {
		t.Errorf("stats = %+v at the start", st)
	}
	s.SetRateLimit(1, nil)
	start := clock.now()
	answered(s, udp("192.168.1.20"), 5)
	answered(s, udp("192.168.1.21"), 4)
	for len(ch) > 0 {
		<-ch
		events++
	}
	st := s.Stats()
	if st.Queries != 6 || events != 6 {
		t.Errorf("queries, events = %d, %d, want 6", st.Queries, events)
	}
	if st.Limited != 3 || st.LimitedLately != 3 || st.LastLimited != netip.MustParseAddr("192.168.1.21") ||
		!st.LastLimitedAt.Equal(start) {
		t.Errorf("stats = %+v", st)
	}
	lines := func(want int) {
		t.Helper()
		if n := strings.Count(logged.String(), "rate limit"); n != want {
			t.Errorf("%d log lines, want %d: %s", n, want, &logged)
		}
	}
	lines(1)
	clock.add(limitedLogEvery)
	answered(s, udp("192.168.1.20"), 5)
	lines(2)
	clock.add(limitedWindow)
	if st := s.Stats(); st.Limited != 5 || st.LimitedLately != 0 {
		t.Errorf("stats = %+v, want 5 dropped, none lately", st)
	}
}

func TestRateLimit_freesIdleBuckets(t *testing.T) {
	s, clock := limitedServer(t, 1)
	for _, ip := range []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"} {
		answered(s, udp(ip), 1)
	}
	if n := len(s.limit.buckets); n != 3 {
		t.Fatalf("%d buckets, want 3", n)
	}
	// Used across the change of maps: the bucket moves along instead of starting anew.
	clock.add(bucketsKept - time.Second)
	answered(s, udp("192.168.1.1"), 3)
	clock.add(time.Second)
	if got := answered(s, udp("192.168.1.1"), 3); got != 1 {
		t.Errorf("%d answers after the change of maps, want 1", got)
	}
	clock.add(bucketsKept)
	answered(s, udp("192.168.1.1"), 1)
	if n := len(s.limit.buckets) + len(s.limit.older); n != 2 { // the same client in both
		t.Errorf("%d buckets held, want the idle clients' gone", n)
	}
}

func TestRateLimit_notForTheServersOwnLookups(t *testing.T) {
	s, _ := limitedServer(t, 1)
	answered(s, udp("192.168.1.20"), 5)
	s.SetRewrites([]Rewrite{{Domain: "lists.example", Answer: "192.0.2.7"}})
	for range 10 {
		if got, err := s.Resolver().LookupHost(t.Context(), "lists.example."); err != nil || len(got) != 1 {
			t.Fatalf("lookup = %v, %v", got, err)
		}
	}
}

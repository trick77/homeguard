package redirect

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fixture struct {
	t   *testing.T
	now time.Time
	c   *Checker
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, now: time.Unix(1_700_000_000, 0)}
	f.c = New(func() time.Time { return f.now })
	return f
}

func (f *fixture) asked(name string, qtype, id uint16, change ...func(*Query)) {
	f.t.Helper()
	q := Query{Name: name, Qtype: qtype, ID: id, Client: netip.MustParseAddr("192.168.1.20"), Served: true}
	for _, c := range change {
		c(&q)
	}
	if !f.c.Asked(q) {
		f.t.Errorf("%q is not taken for a check's", name)
	}
}

func (f *fixture) expect(when string, started Check, v4, v6 Arrival, finished bool) {
	f.t.Helper()
	got, err := f.c.Get(started.ID)
	want := Check{ID: started.ID, Names: started.Names, IPv4: v4, IPv6: v6, Finished: finished}
	if err != nil || got != want {
		f.t.Errorf("%s: %+v, %v, want %+v", when, got, err, want)
	}
}

func TestChecker(t *testing.T) {
	f := newFixture(t)
	started := f.c.Start()
	f.expect("nothing asked", started, Missing, Missing, false)

	f.asked("other."+started.ID+"."+zone, dns.TypeA, 1)
	f.asked("ipv4.unknown."+zone, dns.TypeA, 1)
	f.asked(zone, dns.TypeA, 1)
	f.expect("names of no step", started, Missing, Missing, false)

	f.asked(started.Names.IPv4, dns.TypeA, 2)
	f.asked(started.Names.IPv4, dns.TypeAAAA, 3)
	f.expect("both types asked once", started, Redirected, Missing, false)

	f.asked(started.Names.Direct, dns.TypeA, 2)
	f.expect("the last one", started, Redirected, Missing, true)

	for _, name := range []string{"", "example", "www.example", "not-redirect-check.example"} {
		if f.c.Asked(Query{Name: name}) {
			t.Errorf("%q is taken for a check's", name)
		}
	}

	f.now = f.now.Add(keep)
	if _, err := f.c.Get(started.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("over: %v", err)
	}
	f.asked(started.Names.IPv4, dns.TypeA, 4)
}

func TestChecker_repeated(t *testing.T) {
	f := newFixture(t)
	started := f.c.Start()
	v4 := started.Names.IPv4
	f.asked(v4, dns.TypeA, 7)
	f.now = f.now.Add(2 * time.Second)
	f.asked(v4, dns.TypeA, 7)
	f.expect("the same query again", started, Unanswered, Missing, false)
	f.now = f.now.Add(2 * time.Second)
	f.asked(v4, dns.TypeAAAA, 8)
	f.expect("another type after it", started, Unanswered, Missing, false)

	f.now = f.now.Add(2 * time.Second)
	f.asked(v4, dns.TypeA, 9)
	f.expect("another run, now answered", started, Redirected, Missing, false)
	f.asked(v4, dns.TypeA, 9, func(q *Query) { q.Client = netip.MustParseAddr("192.168.1.21") })
	f.expect("another device with the same id", started, Redirected, Missing, false)
	f.now = f.now.Add(repeatWithin)
	f.asked(v4, dns.TypeA, 9, func(q *Query) { q.Client = netip.MustParseAddr("192.168.1.21") })
	f.expect("another run with the same id", started, Redirected, Missing, false)
}

func TestChecker_refused(t *testing.T) {
	f := newFixture(t)
	started := f.c.Start()
	v6 := started.Names.IPv6
	f.asked(v6, dns.TypeA, 1, func(q *Query) { q.Served = false })
	f.expect("not served", started, Missing, Refused, false)
	f.asked(v6, dns.TypeA, 2)
	f.expect("served by now", started, Missing, Redirected, false)
}

func TestStart_dropsTheOldest(t *testing.T) {
	f := newFixture(t)
	var ids []string
	for range maxChecks + 1 {
		ids = append(ids, f.c.Start().ID)
		f.now = f.now.Add(time.Second)
	}
	if _, err := f.c.Get(ids[0]); !errors.Is(err, ErrNotFound) {
		t.Errorf("the oldest: %v", err)
	}
	for _, id := range ids[1:] {
		if _, err := f.c.Get(id); err != nil {
			t.Errorf("a newer one: %v", err)
		}
	}
}

func TestNew_realClock(t *testing.T) {
	c := New(nil)
	if _, err := c.Get(c.Start().ID); err != nil {
		t.Error(err)
	}
}

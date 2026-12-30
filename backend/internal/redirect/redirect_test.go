package redirect

import (
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestChecker(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := New(func() time.Time { return now })
	started := c.Start()
	expect := func(when string, v4, v6 Arrival, finished bool) {
		t.Helper()
		got, err := c.Get(started.ID)
		want := Check{ID: started.ID, Names: started.Names, IPv4: v4, IPv6: v6, Finished: finished}
		if err != nil || got != want {
			t.Errorf("%s: %+v, %v, want %+v", when, got, err, want)
		}
	}
	asked := func(name string, qtype uint16) {
		t.Helper()
		if !c.Asked(name, qtype) {
			t.Errorf("%q is not taken for a check's", name)
		}
	}
	expect("nothing asked", Missing, Missing, false)

	asked("other."+started.ID+"."+zone, dns.TypeA)
	asked("ipv4.unknown."+zone, dns.TypeA)
	asked(zone, dns.TypeA)
	expect("names of no step", Missing, Missing, false)

	asked(started.Names.IPv4, dns.TypeA)
	asked(started.Names.IPv4, dns.TypeAAAA)
	expect("both types asked once", Redirected, Missing, false)

	asked(started.Names.Direct, dns.TypeA)
	expect("the last one", Redirected, Missing, true)

	asked(started.Names.IPv6, dns.TypeA)
	asked(started.Names.IPv6, dns.TypeA)
	expect("asked again", Redirected, Unanswered, true)

	for _, name := range []string{"", "example", "www.example", "not-redirect-check.example"} {
		if c.Asked(name, dns.TypeA) {
			t.Errorf("%q is taken for a check's", name)
		}
	}

	now = now.Add(keep)
	if _, err := c.Get(started.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("over: %v", err)
	}
	asked(started.Names.IPv4, dns.TypeA)
}

func TestStart_dropsTheOldest(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := New(func() time.Time { return now })
	var ids []string
	for range maxChecks + 1 {
		ids = append(ids, c.Start().ID)
		now = now.Add(time.Second)
	}
	if _, err := c.Get(ids[0]); !errors.Is(err, ErrNotFound) {
		t.Errorf("the oldest: %v", err)
	}
	for _, id := range ids[1:] {
		if _, err := c.Get(id); err != nil {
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

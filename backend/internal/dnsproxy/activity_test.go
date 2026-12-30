package dnsproxy

import (
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
)

// held is the sum of what the entries say, which bytes must always be.
func (c *cache) held() int64 {
	var sum int64
	for el := c.order.Front(); el != nil; el = el.Next() {
		sum += el.Value.(*entry).bytes
	}
	return sum
}

func TestCache_bytes(t *testing.T) {
	a, b := key{name: "a.example"}, key{name: "b.example"}
	small := answer(t, "a.example. 60 IN A 192.0.2.1")
	large := answer(t, "a.example. 60 IN A 192.0.2.1", "a.example. 60 IN A 192.0.2.2")
	if sizeOf(a, small) <= 0 || sizeOf(a, large) <= sizeOf(a, small) {
		t.Fatalf("sizes = %d, %d", sizeOf(a, small), sizeOf(a, large))
	}
	for name, drop := range map[string]func(*cache, *clock){
		"clear":      func(c *cache, _ *clock) { c.clear() },
		"off":        func(c *cache, _ *clock) { c.configure(CacheOptions{}) },
		"one by one": func(c *cache, _ *clock) { c.removeEntry("a.example", 0); c.removeEntry("b.example", 0) },
		"by text":    func(c *cache, _ *clock) { c.removeMatching("example") },
		"expired":    func(c *cache, k *clock) { k.add(time.Minute); c.get(a); c.get(b) },
		"not kept": func(c *cache, _ *clock) {
			none := answer(t, "a.example. 0 IN A 192.0.2.1")
			c.add(a, none)
			c.add(b, none)
		},
		"both at two": func(c *cache, _ *clock) { c.configure(CacheOptions{Size: 1}); c.removeMatching("") },
	} {
		clock := newClock()
		c := newCache(2, clock.now)
		check := func(what string, want int64) {
			t.Helper()
			if got, _ := c.memory(); got != want || got != c.held() {
				t.Errorf("%s: %s = %d bytes, want %d, the entries have %d", name, what, got, want, c.held())
			}
		}
		check("empty", 0)
		c.add(a, small)
		check("one", sizeOf(a, small))
		c.add(a, large)
		check("replaced", sizeOf(a, large))
		c.add(b, small)
		check("two", sizeOf(a, large)+sizeOf(b, small))
		c.add(key{name: "c.example"}, small) // a goes
		check("shrunk", sizeOf(b, small)+sizeOf(key{name: "c.example"}, small))
		c.add(a, small) // b goes
		c.add(b, small) // c goes
		check("two again", sizeOf(a, small)+sizeOf(b, small))
		drop(c, clock)
		check("all gone", 0)
	}
}

func TestCache_history(t *testing.T) {
	clock := newClock()
	c, k := newCache(9, clock.now), key{name: "a.example"}
	check := func(what string, want ...int64) {
		t.Helper()
		if _, got := c.memory(); got == nil || !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", what, got, want)
		}
	}
	m := answer(t, "a.example. 86400 IN A 192.0.2.1")
	one := sizeOf(k, m)
	check("at the start")
	clock.add(sampleEvery - time.Second)
	c.add(k, m)
	check("before the first sample")
	clock.add(time.Second)
	check("the first", one)
	clock.add(3 * sampleEvery)
	c.clear() // what was there until now counts for the gap
	check("nothing happened for long", one, one, one, one)
	clock.add(sampleEvery)
	check("cleared", one, one, one, one, 0)
	clock.add(-2 * sampleEvery)
	check("the clock set back", one, one, one, one, 0)
	clock.add(3 * sampleEvery)
	check("and on again", one, one, one, one, 0, 0)

	c.add(k, m)
	clock.add(24*time.Hour - sampleEvery)
	_, got := c.memory()
	if len(got) != maxSamples || got[0] != 0 || got[1] != one || got[maxSamples-1] != one {
		t.Errorf("a day later %d samples: %v", len(got), got)
	}
	clock.add(1000 * time.Hour)
	if _, got := c.memory(); len(got) != maxSamples || len(c.history) != maxSamples {
		t.Errorf("weeks later %d samples, %d held", len(got), len(c.history))
	}
}

func TestActivity_perMinute(t *testing.T) {
	clock, reported := newClock(), 0
	s := newTestServer(&fake{fn: reply(dns.RcodeSuccess)}, nil, func(o *Options) {
		o.Now = clock.now
		o.Recorder = event.Func(func(event.Event) { reported++ })
	})
	check := func(what string, want ...uint64) {
		t.Helper()
		if got := s.Activity().PerMinute; got == nil || !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", what, got, want)
		}
	}
	check("at the start")
	ask(s, query("a.example."))
	ask(s, query("a.example."))
	s.ServeDNS(&recorder{addr: udp("203.0.113.1")}, query("a.example.")) // refused, not reported
	clock.add(time.Minute - time.Second)
	check("the first minute is not over")
	clock.add(time.Second)
	ask(s, query("a.example."))
	check("the first", 2)
	clock.add(2 * time.Minute)
	check("a quiet one", 2, 1, 0)
	if reported != 3 {
		t.Errorf("%d reported, want 3", reported)
	}

	clock.add(28 * time.Minute) // 31 are over
	want := make([]uint64, activityMinutes)
	want[0] = 1
	check("only the last ones", want...)
	clock.add(30 * time.Minute) // the places of the first minutes are used again
	want[0] = 0
	check("long after", want...)
}

package dnsproxy

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func answer(t *testing.T, records ...string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)
	for _, s := range records {
		m.Answer = append(m.Answer, rr(t, s))
	}
	return m
}

// get and add are lookup and put where nothing is cleared in between.
func (c *cache) get(k key) *dns.Msg { return c.lookup(k).msg }

func (c *cache) add(k key, m *dns.Msg) { c.put(k, m, c.generation) }

func TestCache_countsDownAndExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, k := newCache(10, time.Now), key{name: "a.example"}
		c.add(k, answer(t, "a.example. 60 IN A 192.0.2.1", "a.example. 300 IN A 192.0.2.2"))
		time.Sleep(20 * time.Second)
		m := c.get(k)
		if m == nil || m.Answer[0].Header().Ttl != 40 || m.Answer[1].Header().Ttl != 280 {
			t.Fatalf("after 20s: %v", m)
		}
		m.Answer[0].Header().Ttl = 9999 // the caller's copy
		time.Sleep(20 * time.Second)
		if m := c.get(k); m == nil || m.Answer[0].Header().Ttl != 20 {
			t.Fatalf("after 40s: %v", m)
		}
		time.Sleep(20 * time.Second)
		if m := c.get(k); m != nil {
			t.Fatalf("after 60s: %v", m)
		}
		if c.order.Len() != 0 || len(c.byKey) != 0 {
			t.Error("the expired entry is still held")
		}
	})
}

func TestCache_dropsTheLeastRecentlyUsed(t *testing.T) {
	c := newCache(2, time.Now)
	m := answer(t, "a.example. 60 IN A 192.0.2.1")
	c.add(key{name: "a"}, m)
	c.add(key{name: "b"}, m)
	c.add(key{name: "a"}, m)
	c.add(key{name: "c"}, m)
	if c.get(key{name: "a"}) == nil || c.get(key{name: "b"}) != nil || c.get(key{name: "c"}) == nil {
		t.Error("want a and c kept, b dropped")
	}
	off := newCache(0, time.Now)
	off.add(key{name: "a"}, m)
	if off.get(key{name: "a"}) != nil {
		t.Error("size 0 caches")
	}
}

func TestCache_limits(t *testing.T) {
	const (
		short = "a.example. 5 IN A 192.0.2.1"
		none  = "a.example. 0 IN A 192.0.2.1"
		long  = "a.example. 9999999 IN A 192.0.2.1"
	)
	for name, tc := range map[string]struct {
		opt    CacheOptions
		record string
		want   time.Duration // kept, and the TTL handed out
	}{
		"as it came":       {CacheOptions{}, short, 5 * time.Second},
		"built-in cap":     {CacheOptions{}, long, maxTTL},
		"min":              {CacheOptions{MinTTL: time.Minute}, short, time.Minute},
		"min of zero":      {CacheOptions{MinTTL: time.Minute}, none, time.Minute},
		"max":              {CacheOptions{MaxTTL: time.Hour}, long, time.Hour},
		"max above a day":  {CacheOptions{MaxTTL: 48 * time.Hour}, long, 48 * time.Hour},
		"max wins":         {CacheOptions{MinTTL: time.Hour, MaxTTL: time.Minute}, short, time.Minute},
		"in between":       {CacheOptions{MinTTL: time.Second, MaxTTL: time.Minute}, short, 5 * time.Second},
		"changed later on": {CacheOptions{Size: 9, MaxTTL: 2 * time.Second}, short, 2 * time.Second},
	} {
		clock := newClock()
		c, k := newCache(10, clock.now), key{name: "a.example"}
		if tc.opt.Size == 0 {
			tc.opt.Size = 10
			c.configure(tc.opt)
		}
		m := answer(t, tc.record)
		c.add(k, m)
		c.configure(tc.opt)
		if got := seconds(m); tc.opt.Size == 10 && got != tc.want {
			t.Errorf("%s: first answer has TTL %v, want %v", name, got, tc.want)
		}
		if m := c.get(k); m == nil || seconds(m) != tc.want {
			t.Errorf("%s: at once %v, want TTL %v", name, m, tc.want)
		}
		clock.add(tc.want - time.Second)
		if m := c.get(k); m == nil || seconds(m) != time.Second {
			t.Errorf("%s: a second before the end %v", name, m)
		}
		clock.add(time.Second)
		if m := c.get(k); m != nil {
			t.Errorf("%s: after the end %v", name, m)
		}
	}
}

func seconds(m *dns.Msg) time.Duration { return time.Duration(m.Answer[0].Header().Ttl) * time.Second }

func TestCache_limitsLeaveNegativeAnswersAlone(t *testing.T) {
	for _, opt := range []CacheOptions{
		{Size: 10, MinTTL: 2 * time.Hour}, {Size: 10, MaxTTL: time.Second},
	} {
		clock := newClock()
		c, k := newCache(10, clock.now), key{name: "a.example"}
		c.configure(opt)
		m := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)
		m.Rcode = dns.RcodeNameError
		m.Ns = []dns.RR{rr(t, "example. 900 IN SOA ns.example. root.example. 1 2 3 4 300")}
		c.add(k, m)
		clock.add(299 * time.Second)
		if c.get(k) == nil {
			t.Errorf("%+v: gone before the SOA's 300 s", opt)
		}
		clock.add(time.Second)
		if c.get(k) != nil {
			t.Errorf("%+v: kept past the SOA's 300 s", opt)
		}
	}
}

func TestCache_onlyPositiveAnswersGoStale(t *testing.T) {
	soa := rr(t, "example. 60 IN SOA ns.example. root.example. 1 2 3 4 60")
	missing, noData := answer(t), answer(t)
	missing.Rcode = dns.RcodeNameError
	missing.Ns, noData.Ns = []dns.RR{soa}, []dns.RR{soa}
	for name, tc := range map[string]struct {
		m     *dns.Msg
		stale bool
	}{
		"positive": {answer(t, "a.example. 60 IN A 192.0.2.1"), true},
		"NXDOMAIN": {missing, false},
		"no data":  {noData, false},
	} {
		clock := newClock()
		c, k := newCache(10, clock.now), key{name: "a.example"}
		c.configure(CacheOptions{Size: 10, Optimistic: true})
		c.add(k, tc.m)
		clock.add(59 * time.Second)
		if f := c.lookup(k); f.msg == nil || f.refresh {
			t.Errorf("%s: before its end %+v, want the answer and no refresh", name, f)
		}
		clock.add(time.Second)
		if f := c.lookup(k); (f.msg != nil) != tc.stale || f.refresh != tc.stale {
			t.Errorf("%s: after its end %+v, want it served stale: %t", name, f, tc.stale)
		}
	}
}

func TestCache_shrinksAtOnce(t *testing.T) {
	c := newCache(3, time.Now)
	m := answer(t, "a.example. 60 IN A 192.0.2.1")
	for _, n := range []string{"a", "b", "c"} {
		c.add(key{name: n}, m)
	}
	c.get(key{name: "a"})
	before := c.generation
	c.configure(CacheOptions{Size: 1})
	if c.order.Len() != 1 || len(c.byKey) != 1 || c.get(key{name: "a"}) == nil {
		t.Errorf("%d entries, want only the one used last", c.order.Len())
	}
	c.put(key{name: "b"}, m, before)
	if c.get(key{name: "b"}) != nil {
		t.Error("an answer asked for before came back")
	}
	c.configure(CacheOptions{})
	if c.order.Len() != 0 {
		t.Error("size 0 still holds an entry")
	}
}

// Only news about the name may push out a stale answer.
func TestCache_whatReplacesAStaleAnswer(t *testing.T) {
	failed := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)
	failed.Rcode = dns.RcodeServerFailure
	c, k := newCache(10, time.Now), key{name: "a.example"}
	c.add(k, answer(t, "a.example. 60 IN A 192.0.2.1"))
	c.add(k, failed)
	if c.get(k) == nil {
		t.Error("a server failure pushed the answer out")
	}
	c.add(k, answer(t, "a.example. 0 IN A 192.0.2.2"))
	if m := c.get(k); m != nil {
		t.Errorf("still the old answer after one that must not be kept: %v", m)
	}
}

func TestTTLOf(t *testing.T) {
	const soa = "example. 900 IN SOA ns.example. root.example. 1 2 3 4 300"
	negative := func(rcode int, records ...string) *dns.Msg {
		m := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)
		m.Rcode = rcode
		for _, s := range records {
			m.Ns = append(m.Ns, rr(t, s))
		}
		return m
	}
	truncated := answer(t, "a.example. 60 IN A 192.0.2.1")
	truncated.Truncated = true
	for name, tc := range map[string]struct {
		m    *dns.Msg
		want time.Duration
	}{
		"lowest":             {answer(t, "a.example. 60 IN CNAME b.example.", "b.example. 30 IN A 192.0.2.1"), 30 * time.Second},
		"long":               {answer(t, "a.example. 9999999 IN A 192.0.2.1"), 9999999 * time.Second}, // CacheOptions caps it
		"zero":               {answer(t, "a.example. 0 IN A 192.0.2.1"), 0},
		"truncated":          {truncated, 0},
		"nxdomain":           {negative(dns.RcodeNameError, soa), 5 * time.Minute},
		"nodata":             {negative(dns.RcodeSuccess, soa), 5 * time.Minute},
		"nodata, no soa":     {negative(dns.RcodeSuccess), 0},
		"cname to nothing":   {answer(t, "a.example. 60 IN CNAME b.example."), 0},
		"server failure":     {negative(dns.RcodeServerFailure, soa), 0},
		"nxdomain, long ttl": {negative(dns.RcodeNameError, "example. 99999 IN SOA ns.example. r.example. 1 2 3 4 99999"), maxNegativeTTL},
	} {
		if got := ttlOf(tc.m); got != tc.want {
			t.Errorf("%s = %v, want %v", name, got, tc.want)
		}
	}
}

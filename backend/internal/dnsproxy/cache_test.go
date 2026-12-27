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

func TestCache_countsDownAndExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, k := newCache(10), key{name: "a.example"}
		c.put(k, answer(t, "a.example. 60 IN A 192.0.2.1", "a.example. 300 IN A 192.0.2.2"))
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
	c := newCache(2)
	m := answer(t, "a.example. 60 IN A 192.0.2.1")
	c.put(key{name: "a"}, m)
	c.put(key{name: "b"}, m)
	c.put(key{name: "a"}, m)
	c.put(key{name: "c"}, m)
	if c.get(key{name: "a"}) == nil || c.get(key{name: "b"}) != nil || c.get(key{name: "c"}) == nil {
		t.Error("want a and c kept, b dropped")
	}
	off := newCache(0)
	off.put(key{name: "a"}, m)
	if off.get(key{name: "a"}) != nil {
		t.Error("size 0 caches")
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
		"capped":             {answer(t, "a.example. 9999999 IN A 192.0.2.1"), maxTTL},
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

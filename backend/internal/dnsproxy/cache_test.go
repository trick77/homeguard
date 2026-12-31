package dnsproxy

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"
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

func TestCache_whatGoesStale(t *testing.T) {
	soa := rr(t, "example. 60 IN SOA ns.example. root.example. 1 2 3 4 60")
	for name, tc := range map[string]struct {
		qtype  uint16
		rcode  int
		answer string
		stale  bool
	}{
		"positive":                {dns.TypeA, dns.RcodeSuccess, "a.example. 60 IN A 192.0.2.1", true},
		"no A":                    {dns.TypeA, dns.RcodeSuccess, "", false},
		"no TXT":                  {dns.TypeTXT, dns.RcodeSuccess, "", false},
		"no AAAA":                 {dns.TypeAAAA, dns.RcodeSuccess, "", true},
		"no AAAA behind an alias": {dns.TypeAAAA, dns.RcodeSuccess, "a.example. 60 IN CNAME b.example.", true},
		"no HTTPS":                {dns.TypeHTTPS, dns.RcodeSuccess, "", true},
		"no SVCB":                 {dns.TypeSVCB, dns.RcodeSuccess, "", true},
		"NXDOMAIN for A":          {dns.TypeA, dns.RcodeNameError, "", false},
		"NXDOMAIN for AAAA":       {dns.TypeAAAA, dns.RcodeNameError, "", false},
	} {
		m := new(dns.Msg).SetQuestion("a.example.", tc.qtype)
		m.Rcode, m.Ns = tc.rcode, []dns.RR{soa}
		if tc.answer != "" {
			m.Answer = []dns.RR{rr(t, tc.answer)}
		}
		clock := newClock()
		c, k := newCache(10, clock.now), key{name: "a.example", qtype: tc.qtype}
		c.configure(CacheOptions{Size: 10, Optimistic: true})
		c.add(k, m)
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

// keep adds an answer with the given records, for name and the type of the last one.
func keep(t *testing.T, c *cache, name string, change func(*key), records ...string) {
	t.Helper()
	m := new(dns.Msg)
	for _, s := range records {
		m.Answer = append(m.Answer, rr(t, s))
	}
	k := key{name: name, qtype: m.Answer[len(m.Answer)-1].Header().Rrtype}
	m.SetQuestion(dns.Fqdn(name), k.qtype)
	if change != nil {
		change(&k)
	}
	c.add(k, m)
}

// order lists the names in the cache, the one used last first.
func order(c *cache) string {
	var names []string
	for el := c.order.Front(); el != nil; el = el.Next() {
		names = append(names, el.Value.(*entry).key.name)
	}
	return strings.Join(names, " ")
}

func wantEntries(t *testing.T, what string, c *cache, text string, want ...CacheEntry) {
	t.Helper()
	n, got := c.search(text, 100)
	if n != len(want) || !slices.Equal(got, want) {
		t.Errorf("%s: %d matches, %+v, want %+v", what, n, got, want)
	}
}

func TestSearch_answers(t *testing.T) {
	c := newCache(100, newClock().now)
	long := strings.Repeat("x", 200)
	for _, tc := range []struct {
		records []string
		answer  string
		more    int
	}{
		{[]string{"a.example. 60 IN A 192.0.2.1"}, "192.0.2.1", 0},
		{[]string{
			"a.example. 60 IN CNAME b.example.", "b.example. 60 IN AAAA 2001:db8::1", "b.example. 60 IN AAAA 2001:db8::2",
		}, "2001:db8::1", 1},
		{[]string{"a.example. 60 IN CNAME b.example."}, "b.example", 0},
		{[]string{"a.example. 60 IN PTR nas.example."}, "nas.example", 0},
		{[]string{"a.example. 60 IN NS ns1.example.", "a.example. 60 IN NS ns2.example."}, "ns1.example", 1},
		{[]string{"a.example. 60 IN MX 10 mail.example."}, "mail.example", 0},
		{[]string{"a.example. 60 IN MX 0 ."}, ".", 0},
		{[]string{"a.example. 60 IN SRV 1 2 443 srv.example."}, "srv.example", 0},
		{[]string{"a.example. 60 IN HTTPS 1 . alpn=\"h2\""}, "1 . alpn=\"h2\"", 0},
		{[]string{"a.example. 60 IN TXT \"" + long + "\""}, "\"" + long[:79], 0},
		{[]string{"a.example. 60 IN TYPE65534 \\# 2 abcd"}, "\\# 2 abcd", 0},
	} {
		c.clear()
		keep(t, c, "a.example", nil, tc.records...)
		_, got := c.search("a.example", 1)
		if len(got) != 1 || got[0].Answer != tc.answer || got[0].More != tc.more || got[0].State != CacheFresh ||
			got[0].Seconds != 60 {
			t.Errorf("%v = %+v, want %q and %d more", tc.records, got, tc.answer, tc.more)
		}
	}
}

// Listed is what a lookup would serve, with the time it would give.
func TestSearch_states(t *testing.T) {
	clock := newClock()
	c := newCache(100, clock.now)
	c.configure(CacheOptions{Size: 100, Optimistic: true})
	soa := []dns.RR{rr(t, "example. 90 IN SOA ns.example. root.example. 1 2 3 4 90")}
	const a, aaaa = dns.TypeA, dns.TypeAAAA
	for name, rcode := range map[string]int{"no.example": dns.RcodeNameError, "empty.example": dns.RcodeSuccess} {
		m := new(dns.Msg).SetQuestion(dns.Fqdn(name), aaaa)
		m.Rcode, m.Ns = rcode, soa
		c.add(key{name: name, qtype: aaaa}, m)
	}
	keep(t, c, "yes.example", nil, "yes.example. 60 IN A 192.0.2.1")
	yes := CacheEntry{"yes.example", a, "192.0.2.1", 0, CacheFresh, 60}
	wantEntries(t, "at once", c, "example",
		CacheEntry{"empty.example", aaaa, "", 0, CacheNoData, 90}, CacheEntry{"no.example", aaaa, "", 0, CacheNoName, 90}, yes)

	clock.add(59*time.Second + time.Second/2)
	yes.Seconds = 1
	wantEntries(t, "half a second before the end", c, "yes", yes)
	if m := c.get(key{name: "yes.example", qtype: a}); seconds(m) != time.Second {
		t.Errorf("a client gets TTL %v, the search says 1 s", seconds(m))
	}

	clock.add(time.Second/2 + 30*time.Second)
	yes.State, yes.Seconds = CacheStale, 30
	noData := CacheEntry{"empty.example", aaaa, "", 0, CacheStale, 0}
	wantEntries(t, "the name that does not exist is over", c, "example", noData, yes)

	c.configure(CacheOptions{Size: 100, Optimistic: true, MinTTL: 2 * time.Minute})
	yes.State, yes.Seconds = CacheFresh, 30
	wantEntries(t, "a longer minimum, for positive answers only", c, "example", noData, yes)

	c.configure(CacheOptions{Size: 100})
	wantEntries(t, "not optimistic", c, "example")

	c.configure(CacheOptions{Size: 100, Optimistic: true})
	clock.add(maxStale - 30*time.Second - time.Second)
	yes.State, yes.Seconds = CacheStale, int(maxStale/time.Second)-1
	noData.Seconds = int((maxStale - 31*time.Second) / time.Second)
	wantEntries(t, "a second before it is too old", c, "example", noData, yes)
	clock.add(time.Second)
	noData.Seconds++
	wantEntries(t, "too old", c, "example", noData)
	clock.add(30 * time.Second)
	wantEntries(t, "both too old", c, "example")
	if n := c.order.Len(); n != 3 {
		t.Errorf("%d entries after the searches, want all 3", n)
	}
	if c.counts != (cacheCounts{}) || len(c.refreshing) != 0 {
		t.Errorf("the searches counted: %+v, %d refreshes", c.counts, len(c.refreshing))
	}
}

func TestSearch_mergesTheClientsFlags(t *testing.T) {
	clock := newClock()
	c := newCache(100, clock.now)
	c.configure(CacheOptions{Size: 100, Optimistic: true})
	keep(t, c, "a.example", nil, "a.example. 30 IN A 192.0.2.1")
	keep(t, c, "a.example", func(k *key) { k.do = true }, "a.example. 60 IN A 192.0.2.2")
	keep(t, c, "a.example", func(k *key) { k.cd, k.ad = true, true }, "a.example. 40 IN A 192.0.2.3")
	keep(t, c, "a.example", nil, "a.example. 60 IN AAAA 2001:db8::1")
	v6 := CacheEntry{"a.example", dns.TypeAAAA, "2001:db8::1", 0, CacheFresh, 60}
	wantEntries(t, "the longest", c, "a.example", CacheEntry{"a.example", dns.TypeA, "192.0.2.2", 0, CacheFresh, 60}, v6)
	clock.add(45 * time.Second)
	v6.Seconds = 15
	wantEntries(t, "fresh beats stale", c, "a.example",
		CacheEntry{"a.example", dns.TypeA, "192.0.2.2", 0, CacheFresh, 15}, v6)
	if n := c.removeEntry("a.example", dns.TypeA); n != 1 {
		t.Errorf("removed %d, want 1 for all flags", n)
	}
	wantEntries(t, "removed", c, "a.example", v6)
}

func TestSearch_limitAndOrder(t *testing.T) {
	c := newCache(3, time.Now)
	for _, n := range []string{"c.example", "a.example", "b.example"} {
		keep(t, c, n, nil, n+". 60 IN A 192.0.2.1")
	}
	const before = "b.example a.example c.example"
	for limit, want := range map[int]string{-1: "", 0: "", 2: "a.example b.example", 9: "a.example b.example c.example"} {
		n, got := c.search("example", limit)
		var names []string
		for _, e := range got {
			names = append(names, e.Name)
		}
		if s := strings.Join(names, " "); n != 3 || s != want {
			t.Errorf("limit %d: %d matches, %q, want 3, %q", limit, n, s, want)
		}
	}
	if n, got := c.search("c.ex", 9); n != 1 || got[0].Name != "c.example" {
		t.Errorf("c.ex: %d, %+v", n, got)
	}
	if n, got := c.search("none", 9); n != 0 || len(got) != 0 {
		t.Errorf("none: %d, %+v", n, got)
	}
	if got := order(c); got != before {
		t.Errorf("order = %s, want %s", got, before)
	}
}

func TestSearch_doesNotHoldUpLookups(t *testing.T) {
	c := newCache(10, time.Now)
	keep(t, c, "a.example", nil, "a.example. 60 IN A 192.0.2.1")
	k := key{name: "a.example", qtype: dns.TypeA}
	comparing, goOn, searched := make(chan struct{}), make(chan struct{}), make(chan int, 1)
	c.comparing = func() { close(comparing); <-goOn }
	go func() {
		n, _ := c.search("a", 9)
		searched <- n
	}()
	waittest.Done(t, "the search to compare", comparing)
	looked := make(chan *dns.Msg, 1)
	go func() {
		m := c.get(k)
		c.removeEntry(k.name, k.qtype)
		looked <- m
	}()
	if m := waittest.Recv(t, "a lookup during the search", looked); m == nil {
		t.Error("nothing found during the search")
	}
	close(goOn)
	if n := waittest.Recv(t, "the search", searched); n != 1 {
		t.Errorf("%d matches, want the one there at its start", n)
	}
}

func TestCache_removes(t *testing.T) {
	c := newCache(10, time.Now)
	fill := func() {
		c.clear()
		keep(t, c, "a.shop.example", nil, "a.shop.example. 60 IN A 192.0.2.1")
		keep(t, c, "a.shop.example", func(k *key) { k.do = true }, "a.shop.example. 60 IN A 192.0.2.1")
		keep(t, c, "a.shop.example", nil, "a.shop.example. 60 IN AAAA 2001:db8::1")
		keep(t, c, "shop.example", nil, "shop.example. 60 IN A 192.0.2.1")
		keep(t, c, "other.example", nil, "other.example. 60 IN A 192.0.2.1")
	}
	for _, tc := range []struct {
		what   string
		remove func() int
		want   int
		left   string
	}{
		{"one", func() int { return c.removeEntry("a.shop.example", dns.TypeA) }, 1,
			"other.example shop.example a.shop.example"},
		{"one on its way", func() int { return c.removeEntry("new.example", dns.TypeA) }, 0,
			"other.example shop.example a.shop.example a.shop.example a.shop.example"},
		{"matching", func() int { return c.removeMatching("shop") }, 3, "other.example"},
		{"matching one on its way", func() int { return c.removeMatching("new") }, 0,
			"other.example shop.example a.shop.example a.shop.example a.shop.example"},
	} {
		fill()
		k := key{name: "new.example", qtype: dns.TypeA}
		f := c.lookup(k)
		if n := tc.remove(); n != tc.want {
			t.Errorf("%s: removed %d, want %d", tc.what, n, tc.want)
		}
		if got := order(c); got != tc.left {
			t.Errorf("%s: left %s, want %s", tc.what, got, tc.left)
		}
		m := answer(t, "a.example. 60 IN A 192.0.2.1")
		if c.put(k, m, f.generation) || c.get(k) != nil {
			t.Errorf("%s: the answer on its way was stored", tc.what)
		}
		if !c.put(k, m, c.lookup(k).generation) {
			t.Errorf("%s: an answer asked for since was not stored", tc.what)
		}
	}
	if c.counts != (cacheCounts{}) {
		t.Errorf("counts = %+v, a removal is no eviction", c.counts)
	}
}

func TestCache_countsEvictions(t *testing.T) {
	clock := newClock()
	c := newCache(3, clock.now)
	m := answer(t, "a.example. 60 IN A 192.0.2.1")
	want := func(what string, entries, size int, evicted uint64) {
		t.Helper()
		if e, s, n := c.stats(); e != entries || s != size || n != (cacheCounts{evicted: evicted}) {
			t.Errorf("%s: %d of %d entries, %+v, want %d of %d, %d evicted", what, e, s, n, entries, size, evicted)
		}
	}
	for _, n := range []string{"a", "b", "c", "c"} {
		c.add(key{name: n}, m)
	}
	want("full, one replaced", 3, 3, 0)
	c.add(key{name: "d"}, m)
	want("one too many", 3, 3, 1)
	c.configure(CacheOptions{Size: 1})
	want("smaller", 1, 1, 3)
	clock.add(time.Minute)
	c.get(key{name: "d"})
	want("expired", 0, 1, 3)
	c.add(key{name: "a"}, m)
	c.clear()
	want("cleared", 0, 1, 3)
	c.add(key{name: "a"}, m)
	c.configure(CacheOptions{Size: -1})
	want("switched off", 0, 0, 3)

	c.configure(CacheOptions{Size: 2, Optimistic: true})
	c.add(key{name: "a"}, m)
	c.add(key{name: "b"}, m)
	clock.add(time.Minute)
	c.add(key{name: "c"}, m)
	want("a stale one, still served", 2, 2, 4)
	clock.add(maxStale)
	c.add(key{name: "d"}, m)
	want("one too old to serve", 2, 2, 4)
	c.configure(CacheOptions{Size: 1})
	want("smaller, the dropped one expired", 1, 1, 4)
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

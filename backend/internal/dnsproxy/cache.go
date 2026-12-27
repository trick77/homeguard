package dnsproxy

import (
	"container/list"
	"math"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	maxTTL         = 24 * time.Hour
	maxNegativeTTL = time.Hour
	// staleTTL is short: the client asks again soon and gets the refreshed answer.
	staleTTL = 10
	// maxStale after its expiry an answer is no longer served: by then a changed address is likelier than a hiccup.
	maxStale = 12 * time.Hour
	// maxRefreshes at once: after a quiet night every name asked for is stale, the upstream must not get them all.
	maxRefreshes = 32
)

// CacheOptions is what the owner can change about the cache.
type CacheOptions struct {
	Size           int           // entries, 0 for no cache
	MinTTL, MaxTTL time.Duration // of positive answers; MaxTTL 0 means the built-in 24 h
	Optimistic     bool          // serve an expired positive answer at once and refresh it in the background
}

// clamp puts the TTL of a positive answer within the limits; the upper one wins.
func (o CacheOptions) clamp(ttl time.Duration) time.Duration {
	hi := o.MaxTTL
	if hi <= 0 {
		hi = maxTTL
	}
	return min(max(ttl, o.MinTTL), hi)
}

// key is everything an upstream's answer depends on.
type key struct {
	name       string
	qtype      uint16
	do, cd, ad bool
}

// entry holds the answer as the upstream gave it. The limits apply when it is read, so changed ones count at once.
type entry struct {
	key      key
	msg      *dns.Msg
	stored   time.Time
	ttl      time.Duration
	positive bool
}

// cache is an LRU of upstream answers, each kept as long as its TTL and the options say.
type cache struct {
	now func() time.Time

	mu    sync.Mutex
	opt   CacheOptions
	order *list.List // of *entry, most recently used first
	byKey map[key]*list.Element
	// generation changes when entries are thrown away: an answer asked for before that must not bring one back.
	generation uint64
	refreshing map[key]bool // one refresh per key at a time
}

func newCache(size int, now func() time.Time) *cache {
	return &cache{
		now: now, opt: CacheOptions{Size: size}, order: list.New(), byKey: map[key]*list.Element{},
		refreshing: map[key]bool{},
	}
}

// configure applies o at once, also to what is already kept.
func (c *cache) configure(o CacheOptions) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opt = o
	if c.order.Len() > max(o.Size, 0) {
		c.generation++
		c.shrink()
	}
}

func (c *cache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	c.order.Init()
	c.byKey = map[key]*list.Element{}
}

// shrink drops the oldest entries until the size is kept. The caller holds mu.
func (c *cache) shrink() {
	for c.order.Len() > max(c.opt.Size, 0) {
		c.remove(c.order.Back())
	}
}

// found is what lookup knows about a key.
type found struct {
	msg *dns.Msg // a copy with its TTLs counted down, nil for a miss
	// refresh asks the caller to renew a stale answer and then to call refreshed, whatever came of it.
	refresh    bool
	generation uint64 // for put
}

func (c *cache) lookup(k key) found {
	now := c.now()
	c.mu.Lock()
	opt, f := c.opt, found{generation: c.generation}
	el, ok := c.byKey[k]
	if !ok {
		c.mu.Unlock()
		return f
	}
	e := el.Value.(*entry)
	age := now.Sub(e.stored)
	life := e.ttl
	if e.positive {
		life = opt.clamp(life)
	}
	stale := age >= life
	// A negative answer is never served stale: the name may exist by now.
	if stale && (!opt.Optimistic || !e.positive || age >= life+maxStale) {
		c.remove(el)
		c.mu.Unlock()
		return f
	}
	// Claimed under the same lock that found it stale: of many queries at once only one refreshes.
	if stale && !c.refreshing[k] && len(c.refreshing) < maxRefreshes {
		c.refreshing[k] = true
		f.refresh = true
	}
	c.order.MoveToFront(el)
	c.mu.Unlock()

	f.msg = e.msg.Copy() // e is never changed after put
	eachTTL(f.msg, func(ttl time.Duration) time.Duration {
		if stale {
			return staleTTL * time.Second
		}
		if e.positive {
			ttl = opt.clamp(ttl)
		}
		return max(ttl-age.Truncate(time.Second), 0)
	})
	return f
}

// refreshed ends the refresh a lookup asked for; after the put, or a query in between would start another one.
func (c *cache) refreshed(k key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.refreshing, k)
}

// put keeps m, which a lookup of that generation missed or found stale, and puts the limits on its TTLs: the client
// must not keep it longer than we do.
func (c *cache) put(k key, m *dns.Msg, generation uint64) {
	ttl := ttlOf(m)
	e := &entry{key: k, msg: m.Copy(), stored: c.now(), ttl: ttl, positive: !m.Truncated && positive(m)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.opt.Size <= 0 {
		return
	}
	if e.positive {
		eachTTL(m, c.opt.clamp)
		ttl = c.opt.clamp(ttl)
	}
	if generation != c.generation {
		return
	}
	if ttl <= 0 && !conclusive(m) {
		return // a failure is no news about the name, a stale answer stays
	}
	if el, ok := c.byKey[k]; ok {
		c.remove(el)
	}
	if ttl <= 0 {
		return
	}
	c.byKey[k] = c.order.PushFront(e)
	c.shrink()
}

func (c *cache) remove(el *list.Element) {
	delete(c.byKey, el.Value.(*entry).key)
	c.order.Remove(el)
}

// eachTTL replaces the TTL of every record in m but the EDNS one, whose TTL field holds flags.
func eachTTL(m *dns.Msg, f func(time.Duration) time.Duration) {
	for _, rrs := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range rrs {
			if h := rr.Header(); h.Rrtype != dns.TypeOPT {
				ttl := f(time.Duration(h.Ttl)*time.Second) / time.Second
				h.Ttl = uint32(min(max(ttl, 0), math.MaxUint32)) //nolint:gosec // within its range
			}
		}
	}
}

// conclusive reports an answer about the name, not about the upstream.
func conclusive(m *dns.Msg) bool {
	return !m.Truncated && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError)
}

func positive(m *dns.Msg) bool { return m.Rcode == dns.RcodeSuccess && answers(m) }

// ttlOf is how long the upstream lets m be kept, 0 for not at all: the lowest TTL in it, for a negative answer the
// zone's SOA says (RFC 2308), an hour at most.
func ttlOf(m *dns.Msg) time.Duration {
	if !conclusive(m) {
		return 0
	}
	negative := !positive(m)
	ttl, soa := time.Duration(math.MaxInt64), false
	if negative {
		ttl = maxNegativeTTL
	}
	for _, rrs := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range rrs {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			ttl = min(ttl, time.Duration(rr.Header().Ttl)*time.Second)
			if s, ok := rr.(*dns.SOA); ok {
				soa = true
				ttl = min(ttl, time.Duration(s.Minttl)*time.Second)
			}
		}
	}
	if negative && !soa {
		return 0
	}
	return ttl
}

// answers reports whether m holds a record of the type asked for; a CNAME alone is a chain that ends in nothing.
func answers(m *dns.Msg) bool {
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == m.Question[0].Qtype {
			return true
		}
	}
	return false
}

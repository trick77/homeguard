package dnsproxy

import (
	"container/list"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	maxTTL         = 24 * time.Hour
	maxNegativeTTL = time.Hour
)

// key is everything an upstream's answer depends on.
type key struct {
	name       string
	qtype      uint16
	do, cd, ad bool
}

type entry struct {
	key     key
	msg     *dns.Msg
	stored  time.Time
	expires time.Time
}

// cache is an LRU of upstream answers, each kept as long as its TTL says.
type cache struct {
	size int

	mu    sync.Mutex
	order *list.List // of *entry, most recently used first
	byKey map[key]*list.Element
}

func newCache(size int) *cache {
	return &cache{size: size, order: list.New(), byKey: map[key]*list.Element{}}
}

// get returns a copy with its TTLs counted down, nil for a miss.
func (c *cache) get(k key) *dns.Msg {
	now := time.Now()
	c.mu.Lock()
	el, ok := c.byKey[k]
	if !ok {
		c.mu.Unlock()
		return nil
	}
	e := el.Value.(*entry)
	if !now.Before(e.expires) {
		c.remove(el)
		c.mu.Unlock()
		return nil
	}
	c.order.MoveToFront(el)
	c.mu.Unlock()

	m := e.msg.Copy()                              // e is never changed after put
	age := uint32(now.Sub(e.stored) / time.Second) //nolint:gosec // not expired, so at most maxTTL
	for _, rrs := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range rrs {
			if h := rr.Header(); h.Rrtype != dns.TypeOPT {
				h.Ttl -= min(age, h.Ttl)
			}
		}
	}
	return m
}

func (c *cache) put(k key, m *dns.Msg) {
	ttl := ttlOf(m)
	if ttl <= 0 || c.size == 0 {
		return
	}
	now := time.Now()
	e := &entry{key: k, msg: m.Copy(), stored: now, expires: now.Add(ttl)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.byKey[k]; ok {
		c.remove(el)
	}
	c.byKey[k] = c.order.PushFront(e)
	if c.order.Len() > c.size {
		c.remove(c.order.Back())
	}
}

func (c *cache) remove(el *list.Element) {
	delete(c.byKey, el.Value.(*entry).key)
	c.order.Remove(el)
}

// ttlOf is how long m may be kept, 0 for not at all: the lowest TTL in it, for a negative answer the zone's SOA says
// (RFC 2308).
func ttlOf(m *dns.Msg) time.Duration {
	if m.Truncated || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) {
		return 0
	}
	negative := m.Rcode == dns.RcodeNameError || !answers(m)
	limit := maxTTL
	if negative {
		limit = maxNegativeTTL
	}
	ttl, soa := limit, false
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

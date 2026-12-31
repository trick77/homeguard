package dnsproxy

import (
	"cmp"
	"container/list"
	"maps"
	"math"
	"slices"
	"strings"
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

	// The memory of an answer, measured on the heap with 10000 each of A, AAAA, CNAME chains, TXT and NXDOMAIN with its
	// SOA: sizeOf is within 5% of it. HTTPS with address hints takes 40% more than sizeOf says.
	entryBytes  = 380 // the entry with its places in map and list, and an empty message
	recordBytes = 72  // a record besides its data

	// The memory in use is sampled this often, for a day.
	sampleEvery = 10 * time.Minute
	maxSamples  = int(24 * time.Hour / sampleEvery)
)

// CacheOptions is what the owner can change about the cache.
type CacheOptions struct {
	Size           int           // entries, 0 for no cache
	MinTTL, MaxTTL time.Duration // of positive answers; MaxTTL 0 means the built-in 24 h
	Optimistic     bool          // serve an expired answer at once and refresh it in the background, see lasts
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
	lasting  bool  // may be served stale, see lasts
	bytes    int64 // see sizeOf
}

// sizeOf estimates the memory the answer m for k takes in the cache.
func sizeOf(k key, m *dns.Msg) int64 {
	n := entryBytes + 2*len(k.name) // also in the question
	for _, rrs := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range rrs {
			n += recordBytes + dns.Len(rr)
		}
	}
	return int64(n)
}

// left is how long e is still fresh, 0 or less when it is stale. ok is false when it is not served any more.
func (e *entry) left(opt CacheOptions, now time.Time) (left time.Duration, ok bool) {
	life := e.ttl
	if e.positive {
		life = opt.clamp(life)
	}
	left = life - now.Sub(e.stored)
	return left, left > 0 || opt.Optimistic && e.lasting && -left < maxStale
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
	counts     cacheCounts

	bytes   int64 // of all entries, changed by resize only
	started time.Time
	history []int64 // bytes at every sampleEvery since started, the latest maxSamples
	sampled int64   // how many that were, also those no longer in history

	comparing func() // for tests: called by search once it let go of mu
}

// cacheCounts is what happened since the start.
type cacheCounts struct {
	// evicted entries were dropped for want of room, by a new one or a smaller size, while a lookup would still have
	// served them. Expired and removed ones do not count, nor what goes when the cache is switched off.
	evicted     uint64
	servedStale uint64
	refreshed   uint64 // answers a background refresh renewed
}

// stats returns how many entries there are, how many there may be, and what happened to them.
func (c *cache) stats() (entries, size int, n cacheCounts) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len(), max(c.opt.Size, 0), c.counts
}

// memory returns the estimated bytes of all entries and their history, oldest first.
func (c *cache) memory() (bytes int64, history []int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sample()
	return c.bytes, append([]int64{}, c.history...)
}

// resize changes bytes. The caller holds mu.
func (c *cache) resize(by int64) {
	c.sample() // what was in use until now
	c.bytes += by
}

// sample takes the samples due since the last call: bytes has not changed since, so no timer has to. The caller holds
// mu.
func (c *cache) sample() {
	due := int64(c.now().Sub(c.started) / sampleEvery)
	for range min(due-c.sampled, int64(maxSamples)) {
		c.history = append(c.history, c.bytes)
	}
	c.history = slices.Delete(c.history, 0, max(len(c.history)-maxSamples, 0))
	c.sampled = max(c.sampled, due)
}

func newCache(size int, now func() time.Time) *cache {
	return &cache{
		now: now, opt: CacheOptions{Size: size}, order: list.New(), byKey: map[key]*list.Element{},
		refreshing: map[key]bool{}, started: now(),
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
	c.resize(-c.bytes)
}

// shrink drops the oldest entries until the size is kept. The caller holds mu.
func (c *cache) shrink() {
	now := c.now()
	for c.order.Len() > max(c.opt.Size, 0) {
		el := c.order.Back()
		if _, served := el.Value.(*entry).left(c.opt, now); served && c.opt.Size > 0 {
			c.counts.evicted++
		}
		c.remove(el)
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
	left, ok := e.left(opt, now)
	if !ok {
		c.remove(el)
		c.mu.Unlock()
		return f
	}
	stale := left <= 0
	if stale {
		c.counts.servedStale++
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

// refreshed ends the refresh a lookup asked for; after the put, or a query in between would start another one. stored
// is what the put returned.
func (c *cache) refreshed(k key, stored bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.refreshing, k)
	if stored {
		c.counts.refreshed++
	}
}

// put keeps m, which a lookup of that generation missed or found stale, and puts the limits on its TTLs: the client
// must not keep it longer than we do. It reports whether m is in the cache now.
func (c *cache) put(k key, m *dns.Msg, generation uint64) bool {
	ttl := ttlOf(m)
	e := &entry{
		key: k, msg: m.Copy(), stored: c.now(), ttl: ttl, positive: !m.Truncated && positive(m), lasting: lasts(k, m),
		bytes: sizeOf(k, m),
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.opt.Size <= 0 {
		return false
	}
	if e.positive {
		eachTTL(m, c.opt.clamp)
		ttl = c.opt.clamp(ttl)
	}
	if generation != c.generation {
		return false
	}
	if ttl <= 0 && !conclusive(m) {
		return false // a failure is no news about the name, a stale answer stays
	}
	if el, ok := c.byKey[k]; ok {
		c.remove(el)
	}
	if ttl <= 0 {
		return false
	}
	c.byKey[k] = c.order.PushFront(e)
	c.resize(e.bytes)
	c.shrink()
	return true
}

// row is what the owner sees as one answer: the keys that differ only in the client's flags.
type row struct {
	name  string
	qtype uint16
}

func (k key) row() row { return row{k.name, k.qtype} }

// removeEntry forgets the answers for name and qtype, whatever the client's flags, and returns 1 if there were any.
func (c *cache) removeEntry(name string, qtype uint16) int {
	return c.removeIf(func(k key) bool { return k.name == name && k.qtype == qtype })
}

// removeMatching forgets the answers for all names that contain text and returns how many names and types that were.
func (c *cache) removeMatching(text string) int {
	return c.removeIf(func(k key) bool { return strings.Contains(k.name, text) })
}

func (c *cache) removeIf(match func(key) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++ // also when nothing matches: the answer may be on its way
	rows := map[row]bool{}
	for k, el := range c.byKey {
		if match(k) {
			rows[k.row()] = true
			c.remove(el)
		}
	}
	return len(rows)
}

// The states of a CacheEntry.
const (
	CacheFresh  = "fresh"
	CacheStale  = "stale"   // expired, served once more while it is refreshed; without an Answer it is a CacheNoData
	CacheNoName = "no_name" // the name does not exist
	CacheNoData = "no_data" // the name exists, without a record of the type
)

// CacheEntry is one answer in the cache.
type CacheEntry struct {
	Name    string // normalized
	Qtype   uint16
	Answer  string // the first record of the type in short form, "" for a negative answer
	More    int    // further records of the type
	State   string
	Seconds int // left, for a stale one since it expired
}

// maxAnswerText cuts the records without a short form of their own, a TXT may hold kilobytes.
const maxAnswerText = 80

// search returns how many answers a lookup would serve for names that contain text, and the first limit of them by name
// and type. It leaves the cache as it is, and does not hold up lookups while it compares.
func (c *cache) search(text string, limit int) (matches int, entries []CacheEntry) {
	c.mu.Lock()
	opt, all := c.opt, make([]*entry, 0, c.order.Len())
	for el := c.order.Front(); el != nil; el = el.Next() {
		all = append(all, el.Value.(*entry)) // never changed after put
	}
	c.mu.Unlock()
	if c.comparing != nil {
		c.comparing()
	}

	type served struct {
		*entry
		left time.Duration
	}
	now, best := c.now(), map[row]served{}
	for _, e := range all {
		if !strings.Contains(e.key.name, text) {
			continue
		}
		left, ok := e.left(opt, now)
		if !ok {
			continue
		}
		// The most time left is also a fresh one before a stale one.
		if b, known := best[e.key.row()]; !known || left > b.left {
			best[e.key.row()] = served{e, left}
		}
	}
	rows := slices.SortedFunc(maps.Keys(best), func(a, b row) int {
		return cmp.Or(strings.Compare(a.name, b.name), cmp.Compare(a.qtype, b.qtype))
	})
	for _, r := range rows[:min(len(rows), max(limit, 0))] {
		entries = append(entries, best[r].describe(best[r].left))
	}
	return len(rows), entries
}

// describe is e for the owner, left as entry.left returned it.
func (e *entry) describe(left time.Duration) CacheEntry {
	// Rounded as lookup does: the TTL a client gets.
	d := CacheEntry{
		Name: e.key.name, Qtype: e.key.qtype, State: CacheFresh, Seconds: int((left + time.Second - 1) / time.Second),
	}
	switch {
	case !e.positive && e.msg.Rcode == dns.RcodeNameError:
		d.State = CacheNoName
	case left <= 0:
		d.State, d.Seconds = CacheStale, int(-left/time.Second)
	case !e.positive:
		d.State = CacheNoData
	}
	if !e.positive {
		return d
	}
	d.More = -1
	for _, rr := range e.msg.Answer {
		if rr.Header().Rrtype != e.key.qtype {
			continue
		}
		if d.More++; d.More == 0 {
			d.Answer = shortForm(rr)
		}
	}
	return d
}

// shortForm is the name rr points to, else its data as text: for A and AAAA the address.
func shortForm(rr dns.RR) string {
	var target string
	switch rr := rr.(type) {
	case *dns.CNAME:
		target = rr.Target
	case *dns.DNAME:
		target = rr.Target
	case *dns.PTR:
		target = rr.Ptr
	case *dns.NS:
		target = rr.Ns
	case *dns.MX:
		target = rr.Mx
	case *dns.SRV:
		target = rr.Target
	default:
		// After name, TTL, class and type, which every record's text starts with.
		fields := strings.SplitN(rr.String(), "\t", 5)
		text := []rune(fields[len(fields)-1])
		return string(text[:min(len(text), maxAnswerText)])
	}
	if target == "." { // "no such service", for MX and SRV
		return target
	}
	return strings.TrimSuffix(target, ".")
}

func (c *cache) remove(el *list.Element) {
	e := el.Value.(*entry)
	delete(c.byKey, e.key)
	c.order.Remove(el)
	c.resize(-e.bytes)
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

// lasts reports whether m may be served stale. A negative answer may be wrong by now and would make the lookup fail, but
// not where a client asks for the address besides: for A, AAAA and HTTPS at once, and it waits for the slowest. Most
// names lack one of the latter two.
func lasts(k key, m *dns.Msg) bool {
	if !conclusive(m) || m.Rcode != dns.RcodeSuccess {
		return false
	}
	switch k.qtype {
	case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
		return true
	}
	return answers(m)
}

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

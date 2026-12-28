package dnsproxy

import (
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// burst is what a client may ask at once, as time at the sustained rate: one web page asks for dozens of names.
	burst = 3 * time.Second
	// bucketsKept is how long an idle client's bucket is kept at least. Longer than burst: it is full by then.
	bucketsKept = time.Minute
	// limitedLogEvery keeps a flood of queries from becoming a flood of log lines.
	limitedLogEvery = time.Minute
	limitedWindow   = 10 * time.Minute
)

// limiter is a token bucket per client. A bucket is only the time at which it is full again, so there is nothing to
// refill.
type limiter struct {
	now func() time.Time
	log *slog.Logger

	mu     sync.Mutex
	cost   time.Duration // of one query, 0 for no limit
	exempt []netip.Prefix
	// Buckets not used for a whole bucketsKept go with their map: no search for them, and a map that a flood of
	// addresses blew up does not stay that big.
	buckets, older map[netip.Addr]time.Time
	turned         time.Time // when buckets became a new map

	dropped uint64
	clients map[netip.Addr]uint64 // the part of dropped since the last takeClients
	lately  recent
	last    netip.Addr
	lastAt  time.Time
	logged  time.Time
}

func newLimiter(now func() time.Time, log *slog.Logger) *limiter {
	return &limiter{
		now: now, log: log, clients: map[netip.Addr]uint64{}, lately: newRecent(limitedWindow, now()),
	}
}

func (l *limiter) configure(perSecond int, exempt []netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cost = 0
	if perSecond > 0 {
		l.cost = time.Second / time.Duration(perSecond)
	}
	l.exempt = slices.Clone(exempt)
	l.buckets, l.older, l.turned = map[netip.Addr]time.Time{}, nil, l.now()
}

// allow takes a query of client from its bucket, false when that is empty.
func (l *limiter) allow(client netip.Addr) bool {
	l.mu.Lock()
	ok, log := l.take(client)
	l.mu.Unlock()
	if log {
		l.log.Warn("client over the rate limit, its queries are dropped", "client", client)
	}
	return ok
}

// take also reports whether a drop is due for the log. The caller holds mu.
func (l *limiter) take(client netip.Addr) (ok, log bool) {
	if l.cost == 0 || client.IsLoopback() {
		return true, false
	}
	for _, p := range l.exempt {
		if p.Contains(client) {
			return true, false
		}
	}
	now := l.now()
	if now.Sub(l.turned) >= bucketsKept {
		l.older, l.buckets, l.turned = l.buckets, map[netip.Addr]time.Time{}, now
	}
	full, known := l.buckets[client]
	if !known {
		full = l.older[client]
	}
	if full.Before(now) {
		full = now
	}
	if full = full.Add(l.cost); full.Sub(now) <= burst {
		l.buckets[client] = full
		return true, false
	}
	l.dropped++
	countAs := client
	if _, known := l.clients[client]; !known && len(l.clients) >= maxLimitedClients {
		countAs = netip.Addr{}
	}
	l.clients[countAs]++
	l.lately.add(now, 1)
	l.last, l.lastAt = client, now
	if !l.logged.IsZero() && now.Sub(l.logged) < limitedLogEvery {
		return false, false
	}
	l.logged = now
	return false, true
}

// takeClients returns the drops by client since the last call and starts over.
func (l *limiter) takeClients() map[netip.Addr]uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	taken := l.clients
	l.clients = map[netip.Addr]uint64{}
	return taken
}

// stats fills in the limiter's part of st.
func (l *limiter) stats(st *Stats) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st.Limited, st.LimitedLately = l.dropped, l.lately.count(l.now())
	st.LastLimited, st.LastLimitedAt = l.last, l.lastAt
}

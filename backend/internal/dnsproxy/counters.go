package dnsproxy

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// maxMillis is the last duration counted by itself: no attempt takes longer than queryTimeout.
	maxMillis = 5000
	// maxLimitedClients between two takes: a flood of made-up addresses must not fill the memory.
	maxLimitedClients = 1024
)

// Counters is what happened since the last TakeCounters.
type Counters struct {
	Upstreams []UpstreamCounters    // in the configured order, only those with anything counted
	Limited   map[netip.Addr]uint64 // queries the rate limit dropped, by client; the zero Addr has those beyond the bound
}

// UpstreamCounters is what one upstream was asked. An attempt cut off by the shutdown or the query's own timeout is not
// in it.
type UpstreamCounters struct {
	Upstream string         // Upstream.String(): no path, so no key
	Queries  uint64         // attempts
	Failed   uint64         // those of them with an error, or an answer that says nothing about the name (see noAnswer)
	Millis   map[int]uint64 // duration of the others, per whole millisecond; above 5000 under 5001
}

// TakeCounters returns what was counted since the last call and starts over. The home network's own resolver does not
// count.
func (s *Server) TakeCounters() Counters {
	return Counters{Upstreams: s.up.count.take(), Limited: s.limit.takeClients()}
}

// attempts counts what a pool asks its upstreams.
type attempts struct {
	ups []Upstream

	mu sync.Mutex
	by []UpstreamCounters // one per upstream
}

func newAttempts(ups []Upstream) *attempts {
	a := &attempts{ups: ups}
	a.by = a.none()
	return a
}

func (a *attempts) none() []UpstreamCounters {
	by := make([]UpstreamCounters, len(a.ups))
	for i, u := range a.ups {
		by[i] = UpstreamCounters{Upstream: u.String(), Millis: map[int]uint64{}}
	}
	return by
}

// add counts an attempt at the nth upstream. A nil a counts nothing.
func (a *attempts) add(n int, took time.Duration, answered bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := &a.by[n]
	c.Queries++
	if !answered {
		c.Failed++
		return
	}
	c.Millis[int(min(took.Milliseconds(), maxMillis+1))]++
}

func (a *attempts) take() []UpstreamCounters {
	fresh := a.none()
	a.mu.Lock()
	by := a.by
	a.by = fresh
	a.mu.Unlock()
	var counted []UpstreamCounters
	for _, c := range by {
		if c.Queries > 0 {
			counted = append(counted, c)
		}
	}
	return counted
}

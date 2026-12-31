package dnsproxy

import (
	"net/netip"
	"slices"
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
	Upstreams []UpstreamCounters    // in the order they were first counted
	Limited   map[netip.Addr]uint64 // queries the rate limit dropped, by client; the zero Addr has those beyond the bound
}

// UpstreamCounters is what one upstream was asked. An attempt cut off by the shutdown or the request's own timeout is not
// in it.
type UpstreamCounters struct {
	Upstream string         // Upstream.String(): no path, so no key
	Queries  uint64         // attempts
	Failed   uint64         // those of them with an error, or an answer that says nothing about the name (see noAnswer)
	Millis   map[int]uint64 // duration of the others, per whole millisecond; above 5000 under 5001
	Route    int64          // the ID of the route it was asked for, 0 for none: the same one may serve both
}

// TakeCounters returns what was counted since the last call and starts over. The home network's own resolver does not
// count.
func (s *Server) TakeCounters() Counters {
	return Counters{Upstreams: s.asked.take(), Limited: s.limit.takeClients()}
}

// attempts counts what the pools of a Server ask their upstreams. It outlives a pool: SetUpstreams must not lose what
// was not taken yet, nor the queries still under way on the old one.
type attempts struct {
	mu sync.Mutex
	by []UpstreamCounters // one per route and name
}

// add counts an attempt at u for a route, 0 for none. A nil a counts nothing.
func (a *attempts) add(route int64, u Upstream, took time.Duration, answered bool) {
	if a == nil {
		return
	}
	name := u.String()
	a.mu.Lock()
	defer a.mu.Unlock()
	n := slices.IndexFunc(a.by, func(c UpstreamCounters) bool { return c.Upstream == name && c.Route == route })
	if n < 0 {
		n = len(a.by)
		a.by = append(a.by, UpstreamCounters{Upstream: name, Route: route, Millis: map[int]uint64{}})
	}
	c := &a.by[n]
	c.Queries++
	if !answered {
		c.Failed++
		return
	}
	c.Millis[int(min(took.Milliseconds(), maxMillis+1))]++
}

func (a *attempts) take() []UpstreamCounters {
	a.mu.Lock()
	defer a.mu.Unlock()
	by := a.by
	a.by = nil
	return by
}

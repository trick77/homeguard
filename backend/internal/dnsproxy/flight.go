package dnsproxy

import (
	"context"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// joinable is how long after its start a flight takes further queries. A client that got no answer asks again after
// about a second: its packet may be lost on the way to the upstream, so that retry has to send a new one. Well below
// attemptTimeout, or the retry waits for the lost packet too.
const joinable = time.Second

// flightKey is what queries must have in common to share one upstream request.
type flightKey struct {
	to  *pool // after SetUpstreams nobody waits for the old ones
	key key
	// generation is the cache's when the query missed: one that comes after answers were thrown away must not get an
	// answer asked for before that.
	generation uint64
}

// flight is one upstream request and the queries that wait for it.
type flight struct {
	started time.Time
	joined  int // queries that wait or waited, for tests; flights.mu guards it

	done chan struct{} // closed when the flight is over; what follows is set before and never changed after
	msg  *dns.Msg      // nil when there is no answer; every query takes a copy
	// asked is whether an upstream was asked. With an answer but without that it came from the cache, without either the
	// shutdown came first.
	asked bool
}

// flights are the upstream requests under way for queries that missed the cache.
type flights struct {
	mu    sync.Mutex
	byKey map[flightKey]*flight // the latest for each key; one it replaced goes on for those that wait for it

	joining func() // for tests: called by a query between its cache miss and its look into byKey
}

// join returns the flight for k, and whether it is a new one, which the caller has to start.
func (fs *flights) join(k flightKey) (f *flight, created bool) {
	if fs.joining != nil {
		fs.joining()
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	f = fs.byKey[k]
	if now := time.Now(); f == nil || now.Sub(f.started) >= joinable {
		f, created = &flight{started: now, done: make(chan struct{})}, true
		fs.byKey[k] = f
	}
	f.joined++
	return f, created
}

// end removes f and then releases its result: a query released first could ask again and get the same failure back.
func (fs *flights) end(k flightKey, f *flight) {
	fs.mu.Lock()
	if fs.byKey[k] == f { // not the one that replaced it
		delete(fs.byKey, k)
	}
	fs.mu.Unlock()
	close(f.done)
}

// share returns a copy of the answer to k that all queries for it within joinable wait for, nil when there is none by
// deadline or the end of ctx. The flight goes on without a query that gives up, and fills the cache for the next one.
func (s *Server) share(ctx context.Context, deadline time.Time, k flightKey) (m *dns.Msg, cached, asked bool) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	f, created := s.flights.join(k)
	if created && !s.background.run(func(ctx context.Context) { s.fly(ctx, k, f) }) {
		s.flights.end(k, f)
	}
	select {
	case <-f.done:
	case <-ctx.Done():
		s.countFailure(k.to)
		return nil, false, true
	}
	if f.msg == nil {
		if f.asked {
			s.countFailure(k.to)
		}
		return nil, false, f.asked
	}
	if !f.asked {
		s.cached.Add(1)
	}
	return f.msg.Copy(), !f.asked, f.asked
}

// fly gets the answer to k for the queries that wait for f. The answer is in the cache before f leaves the table: a
// query in between would find neither and ask the upstream again.
func (s *Server) fly(ctx context.Context, k flightKey, f *flight) {
	defer s.flights.end(k, f)
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	// Once more: another flight may have ended between the query's miss and its look into the table.
	c := s.cache.lookup(k.key)
	if c.refresh {
		s.refresh(k.to, k.key, c.generation)
	}
	if c.msg != nil {
		f.msg = c.msg
		return
	}
	f.asked = true
	m, err := k.to.Exchange(ctx, k.key.question())
	if err != nil {
		if s.background.ctx.Err() == nil { // cut off by the shutdown says nothing about the upstream
			s.logFailure(err)
		}
		return
	}
	s.cache.put(k.key, m, c.generation) // before the release: it changes the TTLs of m
	f.msg = m
}

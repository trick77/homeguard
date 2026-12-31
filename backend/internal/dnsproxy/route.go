package dnsproxy

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// Route sends the names it covers to upstreams of its own. It chooses only who is asked: whether a name is answered at
// all is decided before.
type Route struct {
	ID        int64    // above 0
	Domains   []string // normalized, each with everything below it
	Lists     []int64  // see Options.Listed
	Upstreams []Upstream
}

// ParseRouteUpstream is ParseUpstream for a Route, which takes none that is not encrypted.
func ParseRouteUpstream(s string) (Upstream, error) {
	u, err := ParseUpstream(s)
	if err != nil {
		return nil, err
	}
	if !u.Encrypted() {
		return nil, errors.New("a route takes encrypted resolvers only, tls:// or https://")
	}
	return u, nil
}

func (r Route) equal(o Route) bool {
	return r.ID == o.ID && slices.Equal(r.Domains, o.Domains) && slices.Equal(r.Lists, o.Lists) &&
		slices.EqualFunc(r.Upstreams, o.Upstreams, func(a, b Upstream) bool { return a.Address() == b.Address() })
}

// route is a Route in use.
type route struct {
	Route
	domains map[string]bool
	pool    *pool

	mu     sync.Mutex
	failed time.Time // since when no question got an answer, zero while they do
}

func (r *route) covers(name string, listed func(lists []int64, name string) bool) bool {
	for d, ok := name, len(r.domains) > 0; ok; _, d, ok = strings.Cut(d, ".") {
		if r.domains[d] {
			return true
		}
	}
	return len(r.Lists) > 0 && listed != nil && listed(r.Lists, name)
}

func (r *route) noteFailure(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed.IsZero() {
		r.failed = now
	}
}

func (r *route) noteAnswer() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failed = time.Time{}
}

func (r *route) failedSince() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failed
}

// SetRoutes replaces the routes, the first that covers a name counts. The same ones again change nothing. Queries under
// way finish on the old ones, whose idle connections are closed: their Upstreams must be new values.
func (s *Server) SetRoutes(rs []Route) {
	s.routesMu.Lock()
	defer s.routesMu.Unlock()
	old := s.loadRoutes()
	if slices.EqualFunc(old, rs, func(o *route, r Route) bool { return o.equal(r) }) {
		return
	}
	routes := make([]*route, 0, len(rs))
	for _, r := range rs {
		n := &route{Route: r, domains: make(map[string]bool, len(r.Domains))}
		for _, d := range r.Domains {
			n.domains[d] = true
		}
		n.pool = &pool{ups: r.Upstreams, log: s.opt.Log, count: s.asked, route: n}
		routes = append(routes, n)
	}
	s.routes.Store(&routes)
	// What another resolver answered must not outlive the change: it may be why the owner made it.
	s.cache.clear()
	for _, o := range old {
		for _, u := range o.Upstreams {
			closeIdle(u)
		}
	}
}

func (s *Server) loadRoutes() []*route {
	if rs := s.routes.Load(); rs != nil {
		return *rs
	}
	return nil
}

// poolFor is who to ask for a normalized name. A route's own upstreams never fall back to the others: that would tell
// them the very name the route keeps from them.
func (s *Server) poolFor(name string) *pool {
	for _, r := range s.loadRoutes() {
		if r.covers(name, s.opt.Listed) {
			return r.pool
		}
	}
	return s.up.Load()
}

// LookupRoute returns the ID of the route that covers a normalized name, 0 for none. Whether the name is blocked or
// answered here is not looked at.
func (s *Server) LookupRoute(name string) int64 { return s.poolFor(name).routeID() }

// RouteFailures returns since when a route got no answer, by ID; one that works or was not asked yet is not in it.
func (s *Server) RouteFailures() map[int64]time.Time {
	out := make(map[int64]time.Time)
	for _, r := range s.loadRoutes() {
		if at := r.failedSince(); !at.IsZero() {
			out[r.ID] = at
		}
	}
	return out
}

// routeID is the ID of the route the pool belongs to, 0 for none.
func (p *pool) routeID() int64 {
	if p == nil || p.route == nil {
		return 0
	}
	return p.route.ID
}

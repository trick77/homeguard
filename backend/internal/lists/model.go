package lists

import (
	"time"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/services"
)

// row is a list as it is stored.
// Table: list
type row struct {
	id        int64
	catalogID string // "" for the user's own
	name      string // "" for none
	url       string // "" for a pasted one
	pasted    bool   // it has content instead of a URL
	class     filter.Class
	enabled   bool // as List.Enabled
	routed    bool // a DNS route uses it
	rules     int
	updated   *int64 // unix ms, nil: never loaded
	err       string
}

// inUse reports whether the filter needs the list, and nothing may take it away.
func (r row) inUse() bool { return r.enabled || r.routed }

// Policy is what is blocked for the devices in it, besides the threat lists, which count for all.
// Table: policy
type Policy struct {
	ID           int64
	Name         string
	Allow, Block []string  // its own domains, sorted, never nil
	Lists        []int64   // the nuisance and allow lists it uses, never nil; those of classesForAll are never in it
	PausedUntil  time.Time // zero: not paused, also when it has passed
	SafeSearch   bool
	YouTube      string // a level of package safesearch, "" for off
	KeepDNS      bool   // refuses the names of package owndns
	Devices      int

	Services          []string          // ids of package services it blocks, sorted, never nil
	FreeTimes         services.Schedule // when it lets them through, by start, never nil
	ServicesFreeUntil time.Time         // zero: they are blocked now
}

// Route sends the names of its domains and lists to resolvers of its own, for every policy: a name blocked in one is
// not asked for at all.
// Table: dns_route
type Route struct {
	ID        int64
	Name      string
	Domains   []string // sorted, each with everything below it, never nil
	Lists     []int64  // of class nuisance, never nil
	Upstreams []RouteUpstream
}

// RouteUpstream is a resolver of a route. Its address may hold an account's key: show and log String.
// Table: dns_route_upstream
type RouteUpstream struct {
	ID int64 // 0 for one that is not stored yet
	dnsproxy.Upstream
}

// routeDomain is a domain of a route's own.
// Table: dns_route_domain
type routeDomain struct {
	route  int64
	domain string
}

// routeList is a list whose names go by a route.
// Table: dns_route_list
type routeList struct{ route, list int64 }

// use is a list that a policy uses.
// Table: policy_list
type use struct{ policy, list int64 }

// policyService is a service a policy blocks.
// Table: policy_service
type policyService struct {
	policy  int64
	service string // an id of package services, maybe one of a later or older version
}

// policyFreeTime is a time a policy lets its services through.
// Table: policy_free_time
type policyFreeTime struct {
	policy   int64
	weekday  int // 1 is Monday
	from, to services.Clock
}

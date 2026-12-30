package dnsproxy

import (
	"slices"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/services"
)

// blockedServices are the services one policy blocks. Never changed once in use; nil is none.
type blockedServices struct {
	names services.Names
	free  services.Schedule
}

// serviceTables are those of every policy.
type serviceTables map[int64]*blockedServices

// of returns the services of policy, an unknown one counts as filter.DefaultPolicy, as in the filter.
func (ts serviceTables) of(policy int64) *blockedServices {
	if t, ok := ts[policy]; ok {
		return t
	}
	return ts[filter.DefaultPolicy]
}

// find returns the domain of a blocked service that covers a normalized name, "" for none.
func (b *blockedServices) find(name string) string {
	if b == nil {
		return ""
	}
	return b.names.Find(name)
}

// SetServices replaces the services every policy blocks, and their free times, at once.
func (s *Server) SetServices(by map[int64]services.Choice) {
	ts := make(serviceTables, len(by))
	for policy, c := range by {
		ts[policy] = &blockedServices{names: services.NamesOf(c.Blocked), free: slices.Clone(c.Free)}
	}
	s.services.Store(&ts)
}

// LookupService returns the domain of a service policy blocks that covers a normalized name, "" for none, and until when
// it is let through, the zero time when it is not. The filter is not asked, as in LookupSafeSearch.
func (s *Server) LookupService(policy int64, name string) (domain string, freeUntil time.Time) {
	b := s.services.Load().of(policy)
	if domain = b.find(name); domain != "" {
		freeUntil, _ = b.free.Until(s.opt.Now())
	}
	return domain, freeUntil
}

// endWith cuts the TTLs of resp down to end: the clients' caches would keep the name working after it.
func endWith(resp *dns.Msg, left time.Duration) {
	left = max(left.Truncate(time.Second), time.Second)
	eachTTL(resp, func(ttl time.Duration) time.Duration { return min(ttl, left) })
}

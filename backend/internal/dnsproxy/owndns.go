package dnsproxy

import (
	"maps"

	"github.com/trick77/homeguard/internal/filter"
)

// keepDNS says for every policy whether it refuses the names of other encrypted resolvers. Never changed once in use.
type keepDNS map[int64]bool

// of is the switch of policy, an unknown one counts as filter.DefaultPolicy, as in the filter.
func (k keepDNS) of(policy int64) bool {
	if on, ok := k[policy]; ok {
		return on
	}
	return k[filter.DefaultPolicy]
}

// SetKeepDNS replaces the switch "DNS stays here" of every policy at once.
func (s *Server) SetKeepDNS(on map[int64]bool) {
	k := keepDNS(maps.Clone(on))
	s.keepDNS.Store(&k)
}

package dnsproxy

import (
	"context"
	"net/netip"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/filter"
)

// LookupPTR returns the normalized name the local upstream has for a home address, ok is false for none. It is our own
// question, so it is neither filtered, counted nor reported. Nor cached: the reverse name of a public IPv6 address
// goes to the other upstreams when a client asks, and the cache does not tell the two answers apart.
func (s *Server) LookupPTR(ctx context.Context, ip netip.Addr) (name string, ok bool) {
	if s.local == nil {
		return "", false
	}
	reverse, err := dns.ReverseAddr(ip.Unmap().WithZone("").String())
	if err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	q := new(dns.Msg).SetQuestion(reverse, dns.TypePTR)
	q.SetEdns0(ednsSize, false)
	m, err := s.local.Exchange(ctx, q)
	if err != nil || m.Rcode != dns.RcodeSuccess {
		return "", false
	}
	for _, rr := range m.Answer {
		if p, isPTR := rr.(*dns.PTR); isPTR {
			name = filter.Normalize(p.Ptr)
			return name, name != ""
		}
	}
	return "", false
}

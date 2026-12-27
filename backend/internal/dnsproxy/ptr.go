package dnsproxy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/filter"
)

var errNoLocalUpstream = errors.New("no local upstream is configured")

// LookupPTR returns the normalized name the local upstream has for a home address. ok is false when it answered that
// there is none, err is set when there was no answer. It is our own question, so it is neither filtered, counted nor
// reported. Nor cached: the reverse name of a public IPv6 address goes to the other upstreams when a client asks, and
// the cache does not tell the two answers apart.
func (s *Server) LookupPTR(ctx context.Context, ip netip.Addr) (name string, ok bool, err error) {
	if s.local == nil {
		return "", false, errNoLocalUpstream
	}
	reverse, err := dns.ReverseAddr(ip.Unmap().WithZone("").String())
	if err != nil {
		return "", false, err
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	q := new(dns.Msg).SetQuestion(reverse, dns.TypePTR)
	q.SetEdns0(ednsSize, false)
	m, err := s.local.Exchange(ctx, q)
	if err != nil {
		return "", false, err
	}
	if noAnswer(m.Rcode) {
		return "", false, fmt.Errorf("the local upstream answered %s", dns.RcodeToString[m.Rcode])
	}
	if m.Rcode != dns.RcodeSuccess {
		return "", false, nil
	}
	for _, rr := range m.Answer {
		if p, isPTR := rr.(*dns.PTR); isPTR {
			name = filter.Normalize(p.Ptr)
			return name, name != "", nil
		}
	}
	return "", false, nil
}

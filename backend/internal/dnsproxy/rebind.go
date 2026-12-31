package dnsproxy

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
)

// homeByDesign are the domains whose names belong to addresses at home.
var homeByDesign = []string{
	// A name stands for the address written in it, so that a media server at home gets a certificate. Nobody can point one
	// elsewhere later, which is what rebinding needs.
	"plex.direct",
	// The routers' own, answered by them where one is the upstream. The first ones are no public domains at all; the owner
	// need not have configured any of them as local.
	"corp", "home", "home.arpa", "internal", "intranet", "lan", "local", "localdomain", "localhost", "private",
	"fritz.box", "speedport.ip",
}

// ofHome reports a name that may lead into the home network. A single label is no public name either.
func ofHome(name string) bool {
	return !strings.Contains(name, ".") ||
		slices.ContainsFunc(homeByDesign, func(domain string) bool { return below(name, domain) })
}

// SetRebindProtection says whether a public name may point into the home network: a web page could otherwise reach the
// router or a NAS through the visitor's browser, under its own name.
func (s *Server) SetRebindProtection(on bool) { s.rebindProtection.Store(on) }

// keepOut refuses m, the answer for name, whose verdict is v, when it leads into the home network, or only notes that
// while paused. d is the decision so far: what blocks for another reason goes first, and Safe Search made its own answer.
func (s *Server) keepOut(
	req, m *dns.Msg, name string, v filter.Verdict, d decision, paused bool,
) (*dns.Msg, decision) {
	if !s.rebindProtection.Load() || d.result != event.Allowed || d.passed != "" || d.safeSearch || ownAllow(v) ||
		ofHome(name) {
		return m, d
	}
	addr := homeAddr(m)
	if !addr.IsValid() {
		return m, d
	}
	// The address is the rule: nothing else in the log tells where the name led.
	refused := decision{
		result: event.AdBlocked, rebind: true, rule: addr.String(), cached: d.cached, upstream: d.upstream, route: d.route,
	}
	if paused {
		cutTTLs(m)
		refused.result, refused.passed = event.Allowed, event.AdBlocked
		return m, refused
	}
	return s.block(req), refused
}

// homeAddr returns the first address in m that belongs to a home network, the zero Addr for none. The hints of HTTPS and
// SVCB records count: a browser connects to them.
func homeAddr(m *dns.Msg) netip.Addr {
	for _, section := range [][]dns.RR{m.Answer, m.Extra} {
		for _, rr := range section {
			for _, ip := range addressesOf(rr) {
				if a, ok := netip.AddrFromSlice(ip); ok && atHome(a.Unmap()) {
					return a.Unmap()
				}
			}
		}
	}
	return netip.Addr{}
}

func addressesOf(rr dns.RR) []net.IP {
	switch rr := rr.(type) {
	case *dns.A:
		return []net.IP{rr.A}
	case *dns.AAAA:
		return []net.IP{rr.AAAA}
	case *dns.HTTPS:
		return hints(rr.Value)
	case *dns.SVCB:
		return hints(rr.Value)
	}
	return nil
}

func hints(values []dns.SVCBKeyValue) []net.IP {
	var ips []net.IP
	for _, kv := range values {
		switch kv := kv.(type) {
		case *dns.SVCBIPv4Hint:
			ips = append(ips, kv.Hint...)
		case *dns.SVCBIPv6Hint:
			ips = append(ips, kv.Hint...)
		}
	}
	return ips
}

// atHome reports a private or link-local address, or the client's own. Not 0.0.0.0 and ::, a filtering upstream's way to
// block. Not the rest of 127.0.0.0/8, in which block lists for mail answer. Not 100.64.0.0/10, which overlay networks
// put in public names.
func atHome(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLinkLocalUnicast() || a == netip.IPv6Loopback() || a == netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

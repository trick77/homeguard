//go:build freebsd

package neigh

import (
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/net/route"
)

// readNeighbours asks the kernel for the neighbours of all interfaces, IPv4 and
// IPv6. One family may be switched off, the other one's entries still count.
func readNeighbours() ([]Neighbour, error) {
	v4, err4 := readFamily(syscall.AF_INET)
	v6, err6 := readFamily(syscall.AF_INET6)
	if err4 != nil && err6 != nil {
		return nil, fmt.Errorf("read neighbour table: %w", errors.Join(err4, err6))
	}
	return append(v4, v6...), nil
}

// readFamily returns the usable entries of one address family. The kernel keeps
// neighbours apart from the routes: only a dump by flags that asks for
// RTF_LLINFO lists them, and the caller has to name the family.
func readFamily(family int) ([]Neighbour, error) {
	const neighbours = route.RIBType(syscall.NET_RT_FLAGS)
	raw, err := route.FetchRIB(family, neighbours, syscall.RTF_LLINFO)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(neighbours, raw)
	if err != nil {
		return nil, err
	}
	return parseMessages(msgs), nil
}

func parseMessages(msgs []route.Message) []Neighbour {
	var out []Neighbour
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		if !ok || len(m.Addrs) <= syscall.RTAX_GATEWAY {
			continue
		}
		// An address the message lacks is nil and fails this as well.
		link, ok := m.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
		if !ok {
			continue
		}
		var dst []byte
		switch a := m.Addrs[syscall.RTAX_DST].(type) {
		case *route.Inet4Addr:
			dst = a.IP[:]
		case *route.Inet6Addr:
			dst = a.IP[:]
		}
		ip, mac, ok := entry(dst, link.Addr)
		if !ok {
			continue
		}
		out = append(out, Neighbour{
			IP: ip, MAC: mac, Interface: m.Index,
			// The message does not say when the neighbour last answered. An ARP
			// entry goes 20 minutes after that, which is soon enough. An NDP
			// entry stays for a day, and one set by hand for ever.
			Online: ip.Is4() && m.Flags&syscall.RTF_STATIC == 0,
		})
	}
	return out
}

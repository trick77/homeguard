//go:build freebsd

package neigh

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

// readTable asks the kernel for the neighbours of all interfaces, IPv4 and
// IPv6. One family may be switched off, the other one's entries still count.
func readTable() (map[netip.Addr]string, error) {
	entries := make(map[netip.Addr]string)
	err4 := readFamily(entries, syscall.AF_INET)
	err6 := readFamily(entries, syscall.AF_INET6)
	if err4 != nil && err6 != nil {
		return nil, fmt.Errorf("read neighbour table: %w", errors.Join(err4, err6))
	}
	return entries, nil
}

// readFamily adds the usable entries of one address family. The kernel keeps
// neighbours apart from the routes: only a dump by flags that asks for
// RTF_LLINFO lists them, and the caller has to name the family.
func readFamily(entries map[netip.Addr]string, family int) error {
	const neighbours = route.RIBType(syscall.NET_RT_FLAGS)
	raw, err := route.FetchRIB(family, neighbours, syscall.RTF_LLINFO)
	if err != nil {
		return err
	}
	msgs, err := route.ParseRIB(neighbours, raw)
	if err != nil {
		return err
	}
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
		if ip, mac, ok := entry(dst, link.Addr); ok {
			entries[ip] = mac
		}
	}
	return nil
}

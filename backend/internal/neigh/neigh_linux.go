//go:build linux

package neigh

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// From linux/neighbour.h; package syscall does not have them.
const (
	sizeofNdMsg = 12 // struct ndmsg
	ndmStateOff = 8  // offset of ndm_state, a uint16

	ndaDst    = 1
	ndaLladdr = 2

	nudIncomplete = 0x01
	nudFailed     = 0x20
	nudNoARP      = 0x40

	// The upper two bits of an attribute type are flags.
	nlaTypeMask = 0x3fff
)

// readTable asks the kernel for the neighbours of all interfaces, IPv4 and IPv6.
func readTable() (map[netip.Addr]string, error) {
	raw, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("read neighbour table: %w", err)
	}
	return parseTable(raw)
}

// parseTable reads the usable entries out of a netlink neighbour dump.
func parseTable(raw []byte) (map[netip.Addr]string, error) {
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil, fmt.Errorf("parse neighbour table: %w", err)
	}
	entries := make(map[netip.Addr]string)
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH {
			continue
		}
		if ip, mac, ok := parseNeighbour(m.Data); ok {
			entries[ip] = mac
		}
	}
	return entries, nil
}

// parseNeighbour reads one message: struct ndmsg, then attributes. ok is false
// for an entry that does not tie an IP address to a device: unresolved ones have
// no MAC address, NOARP ones are multicast, loopback and the like.
func parseNeighbour(b []byte) (ip netip.Addr, mac string, ok bool) {
	if len(b) < sizeofNdMsg {
		return netip.Addr{}, "", false
	}
	state := binary.NativeEndian.Uint16(b[ndmStateOff:])
	if state&(nudIncomplete|nudFailed|nudNoARP) != 0 {
		return netip.Addr{}, "", false
	}

	for b = b[sizeofNdMsg:]; len(b) >= syscall.SizeofRtAttr; {
		size := int(binary.NativeEndian.Uint16(b))
		if size < syscall.SizeofRtAttr || size > len(b) {
			return netip.Addr{}, "", false
		}
		value := b[syscall.SizeofRtAttr:size]
		switch binary.NativeEndian.Uint16(b[2:]) & nlaTypeMask {
		case ndaDst:
			if addr, valid := netip.AddrFromSlice(value); valid {
				ip = normalize(addr)
			}
		case ndaLladdr:
			if len(value) == 6 && [6]byte(value) != [6]byte{} {
				mac = net.HardwareAddr(value).String()
			}
		}
		// Attributes are aligned to 4 bytes, the last one may lack the padding.
		b = b[min((size+3)&^3, len(b)):]
	}
	return ip, mac, ip.IsValid() && mac != ""
}

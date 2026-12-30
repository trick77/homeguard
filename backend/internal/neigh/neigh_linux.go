//go:build linux

package neigh

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"time"
)

// From linux/neighbour.h; package syscall does not have them.
const (
	sizeofNdMsg   = 12 // struct ndmsg
	ndmIfindexOff = 4  // offset of ndm_ifindex, an int32
	ndmStateOff   = 8  // offset of ndm_state, a uint16

	ndaDst       = 1
	ndaLladdr    = 2
	ndaCacheinfo = 3 // struct nda_cacheinfo, begins with ndm_confirmed, a uint32

	nudIncomplete = 0x01
	nudFailed     = 0x20
	nudNoARP      = 0x40

	// The upper two bits of an attribute type are flags.
	nlaTypeMask = 0x3fff

	// clockTick is the unit of the kernel's times for user space, USER_HZ.
	clockTick = time.Second / 100

	// onlineFor is how long after its last sign of life a neighbour counts as
	// online.
	onlineFor = 10 * time.Minute
)

// readNeighbours asks the kernel for the neighbours of all interfaces, IPv4 and
// IPv6.
func readNeighbours() ([]Neighbour, error) {
	raw, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("read neighbour table: %w", err)
	}
	return parseTable(raw)
}

// parseTable reads the usable entries out of a netlink neighbour dump.
func parseTable(raw []byte) ([]Neighbour, error) {
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil, fmt.Errorf("parse neighbour table: %w", err)
	}
	var out []Neighbour
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH {
			continue
		}
		if n, ok := parseNeighbour(m.Data); ok {
			out = append(out, n)
		}
	}
	return out, nil
}

// parseNeighbour reads one message: struct ndmsg, then attributes. ok is false
// for an entry that does not tie an IP address to a device: unresolved ones have
// no MAC address, NOARP ones are multicast, loopback and the like.
func parseNeighbour(b []byte) (n Neighbour, ok bool) {
	if len(b) < sizeofNdMsg {
		return Neighbour{}, false
	}
	state := binary.NativeEndian.Uint16(b[ndmStateOff:])
	if state&(nudIncomplete|nudFailed|nudNoARP) != 0 {
		return Neighbour{}, false
	}
	n.Interface = int(binary.NativeEndian.Uint32(b[ndmIfindexOff:]))

	var dst, lladdr []byte
	for b = b[sizeofNdMsg:]; len(b) >= syscall.SizeofRtAttr; {
		size := int(binary.NativeEndian.Uint16(b))
		if size < syscall.SizeofRtAttr || size > len(b) {
			return Neighbour{}, false
		}
		value := b[syscall.SizeofRtAttr:size]
		switch binary.NativeEndian.Uint16(b[2:]) & nlaTypeMask {
		case ndaDst:
			dst = value
		case ndaLladdr:
			lladdr = value
		case ndaCacheinfo:
			// Not the state: a small table keeps stale entries for ever.
			if len(value) >= 4 {
				confirmed := time.Duration(binary.NativeEndian.Uint32(value)) * clockTick
				n.Online = confirmed <= onlineFor
			}
		}
		// Attributes are aligned to 4 bytes, the last one may lack the padding.
		b = b[min((size+3)&^3, len(b)):]
	}
	n.IP, n.MAC, ok = entry(dst, lladdr)
	if !ok {
		return Neighbour{}, false
	}
	return n, true
}

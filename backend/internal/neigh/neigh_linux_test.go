//go:build linux

package neigh

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"
)

const (
	nudReachable = 0x02
	nudStale     = 0x04
)

func attr(typ uint16, value []byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(syscall.SizeofRtAttr+len(value)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func message(typ uint16, data []byte) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(syscall.SizeofNlMsghdr+len(data)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, make([]byte, 10)...) // flags, sequence, port
	return append(b, data...)
}

// confirmed is a struct nda_cacheinfo of a neighbour that answered that long ago.
func confirmed(ago time.Duration) []byte {
	return append(binary.NativeEndian.AppendUint32(nil, uint32(ago/clockTick)), make([]byte, 12)...)
}

// neighbour builds one RTM_NEWNEIGH message; a nil mac leaves the attribute out.
func neighbour(ip string, state uint16, mac []byte, more ...[]byte) []byte {
	addr := netip.MustParseAddr(ip)
	family := byte(syscall.AF_INET)
	if addr.Is6() {
		family = syscall.AF_INET6
	}
	data := []byte{family, 0, 0, 0}
	data = binary.NativeEndian.AppendUint32(data, 2) // interface
	data = binary.NativeEndian.AppendUint16(data, state)
	data = append(data, 0, 1) // flags, type
	data = append(data, attr(ndaDst, addr.AsSlice())...)
	if mac != nil {
		data = append(data, attr(ndaLladdr, mac)...)
	}
	data = append(data, slices.Concat(more...)...)
	return message(syscall.RTM_NEWNEIGH, data)
}

func TestParseTable(t *testing.T) {
	mac := []byte{0x02, 0xAB, 0xCD, 0, 0, 0x01}
	var raw []byte
	for _, m := range [][]byte{
		neighbour("192.0.2.1", nudReachable, mac),
		neighbour("2001:db8::1", nudStale, mac),
		neighbour("::ffff:192.0.2.2", nudStale, mac),
		neighbour("192.0.2.3", nudStale, mac, attr(ndaCacheinfo, confirmed(onlineFor))),
		neighbour("192.0.2.4", nudReachable, mac, attr(ndaCacheinfo, confirmed(onlineFor+clockTick))),
		neighbour("192.0.2.10", nudIncomplete, nil),
		neighbour("192.0.2.11", nudFailed, mac),
		neighbour("192.0.2.12", nudNoARP, mac),
		neighbour("192.0.2.13", nudReachable, make([]byte, 6)),
		neighbour("192.0.2.14", nudReachable, []byte{1, 2, 3, 4}),
		neighbour("192.0.2.15", nudReachable, nil),
		message(syscall.RTM_NEWNEIGH, []byte{syscall.AF_INET, 0, 0, 0}),
		message(syscall.NLMSG_DONE, make([]byte, 4)),
	} {
		raw = append(raw, m...)
	}

	got, err := parseTable(raw)
	if err != nil {
		t.Fatal(err)
	}
	const text = "02:ab:cd:00:00:01"
	want := []Neighbour{
		{IP: netip.MustParseAddr("192.0.2.1"), MAC: text, Interface: 2},
		{IP: netip.MustParseAddr("2001:db8::1"), MAC: text, Interface: 2},
		{IP: netip.MustParseAddr("192.0.2.2"), MAC: text, Interface: 2},
		{IP: netip.MustParseAddr("192.0.2.3"), MAC: text, Interface: 2, Online: true},
		{IP: netip.MustParseAddr("192.0.2.4"), MAC: text, Interface: 2},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseNeighbour_badAttributeLength(t *testing.T) {
	for _, size := range []uint16{0, 3, 200} {
		data := make([]byte, sizeofNdMsg)
		data = binary.NativeEndian.AppendUint16(data, size)
		data = binary.NativeEndian.AppendUint16(data, ndaDst)
		if _, ok := parseNeighbour(data); ok {
			t.Errorf("attribute length %d: accepted", size)
		}
	}
}

//go:build freebsd

package neigh

import (
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/net/route"
)

func TestParseMessages(t *testing.T) {
	link := &route.LinkAddr{Addr: []byte{0x02, 0xAB, 0xCD, 0, 0, 0x01}}
	v4 := &route.Inet4Addr{IP: [4]byte{192, 0, 2, 1}}
	v6 := &route.Inet6Addr{IP: netip.MustParseAddr("2001:db8::1").As16()}
	got := parseMessages([]route.Message{
		&route.RouteMessage{Index: 3, Addrs: []route.Addr{v4, link}},
		&route.RouteMessage{Index: 4, Flags: syscall.RTF_STATIC, Addrs: []route.Addr{v4, link}},
		&route.RouteMessage{Index: 3, Addrs: []route.Addr{v6, link}},
		&route.RouteMessage{Index: 3, Addrs: []route.Addr{v4, nil}},
		&route.RouteMessage{Index: 3, Addrs: []route.Addr{v4}},
		&route.InterfaceMessage{},
	})
	const mac = "02:ab:cd:00:00:01"
	want := []Neighbour{
		{IP: netip.MustParseAddr("192.0.2.1"), MAC: mac, Interface: 3, Online: true},
		{IP: netip.MustParseAddr("192.0.2.1"), MAC: mac, Interface: 4},
		{IP: netip.MustParseAddr("2001:db8::1"), MAC: mac, Interface: 3},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

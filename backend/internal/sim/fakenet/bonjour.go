package fakenet

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/sim/world"
)

const (
	bonjourPort    = 5353
	bonjourService = "_simulated._tcp.local."
	// announceEvery is well below how long homeguard listens.
	announceEvery = 500 * time.Millisecond
)

// Announce has a device tell its addresses by multicast DNS on an interface until ctx ends, from its link-local one,
// which has to be there. It tells them again and again instead of waiting for a question: homeguard's never reach a
// socket on its own host, and there all the devices are.
func Announce(ctx context.Context, name string, d *world.Device) error {
	// The port is homeguard's too.
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) (err error) {
		if cerr := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); cerr != nil {
			return cerr
		}
		return err
	}}
	conn, err := lc.ListenPacket(ctx, "udp6", netip.AddrPortFrom(d.Link().WithZone(name), bonjourPort).String())
	if err != nil {
		return fmt.Errorf("multicast DNS for %s: %w", d.Name, err)
	}
	out, err := announcement(d).Pack()
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("multicast DNS for %s: %w", d.Name, err)
	}
	group := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("ff02::fb").WithZone(name), bonjourPort))
	go func() {
		defer func() { _ = conn.Close() }()
		tick := time.NewTicker(announceEvery)
		defer tick.Stop()
		for {
			_, _ = conn.WriteTo(out, group)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return nil
}

// announcement says that a device offers a service, and under which addresses.
func announcement(d *world.Device) *dns.Msg {
	host, instance := d.Name+".local.", d.Name+"."+bonjourService
	header := func(name string, rrtype uint16) dns.RR_Header {
		return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: 120}
	}
	m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Authoritative: true}, Answer: []dns.RR{
		&dns.PTR{Hdr: header(bonjourService, dns.TypePTR), Ptr: instance},
		&dns.SRV{Hdr: header(instance, dns.TypeSRV), Port: 1, Target: host},
	}}
	for _, addr := range []netip.Addr{d.Link(), d.Border()} {
		m.Answer = append(m.Answer, &dns.AAAA{Hdr: header(host, dns.TypeAAAA), AAAA: addr.AsSlice()})
	}
	return m
}

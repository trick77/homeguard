// Package traffic sends the DNS questions of the simulated home network: every device asks from its own source
// address, an everyday baseline plus the staged scenarios.
package traffic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/sim/world"
)

const (
	askTimeout = 5 * time.Second
	udpSize    = 1232

	// Without the breaks most of a flood would overflow the server's socket buffer and never reach the server.
	floodSockets = 4
	floodBurst   = 100 // questions of one socket
	floodBreak   = time.Millisecond
)

// Asker sends one question from a device and returns the answer's rcode.
type Asker interface {
	Ask(ctx context.Context, from *world.Device, name string, qtype uint16, tcp bool) (rcode int, err error)
}

// Flooder is what an Asker may implement to ask faster than the answers come.
type Flooder interface {
	// Flood sends n questions from a device, for the addresses of name(0) to name(n-1) in any order, and waits for no
	// answer: many may never reach the server. It returns early when ctx ends, which is no error.
	Flood(ctx context.Context, from *world.Device, n int, name func(i int) string) (sent int, err error)
}

// asker is the Asker that sends over the network.
type asker struct {
	server4, server6 string
	timeout          time.Duration
}

// NewAsker returns the network Asker. server4 ("127.0.0.1:<port>") answers the devices with an IPv4 address, server6
// ("[::1]:<port>") those with an IPv6 one. Every question goes out on a socket of its own, bound to the device's
// address.
func NewAsker(server4, server6 string) Asker {
	return &asker{server4: server4, server6: server6, timeout: askTimeout}
}

// Ask implements Asker.
func (a *asker) Ask(
	ctx context.Context, from *world.Device, name string, qtype uint16, tcp bool,
) (rcode int, err error) {
	server := a.server4
	if from.Addr.Is6() {
		server = a.server6
	}
	local := netip.AddrPortFrom(from.Addr, 0)
	c := dns.Client{
		Net:     "udp",
		Dialer:  &net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(local), Timeout: a.timeout},
		Timeout: a.timeout,
	}
	if tcp {
		c.Net = "tcp"
		c.Dialer.LocalAddr = net.TCPAddrFromAddrPort(local)
	}
	conn, err := c.DialContext(ctx, server)
	if err != nil {
		return 0, fmt.Errorf("dial from %s: %w", from.Addr, err)
	}
	defer func() { _ = conn.Close() }()
	// The client obeys the context's deadline only, not its cancellation: closing the socket ends the wait.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	q := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype).SetEdns0(udpSize, false)
	r, _, err := c.ExchangeWithConnContext(ctx, q, conn)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return 0, fmt.Errorf("ask from %s: %w", from.Addr, err)
	}
	return r.Rcode, nil
}

// Flood implements Flooder. The answers stay unread, the kernel drops them with the socket.
func (a *asker) Flood(
	ctx context.Context, from *world.Device, n int, name func(i int) string,
) (sent int, err error) {
	server := a.server4
	if from.Addr.Is6() {
		server = a.server6
	}
	d := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(from.Addr, 0)), Timeout: a.timeout}
	var (
		wg   sync.WaitGroup
		errs [floodSockets]error
		out  atomic.Int64
	)
	for worker := range floodSockets {
		wg.Go(func() {
			conn, err := d.DialContext(ctx, "udp", server)
			if err != nil {
				if ctx.Err() == nil {
					errs[worker] = fmt.Errorf("dial from %s: %w", from.Addr, err)
				}
				return
			}
			defer func() { _ = conn.Close() }()
			for i, asked := worker, 0; i < n; i, asked = i+floodSockets, asked+1 {
				if asked%floodBurst == 0 && !pause(ctx, floodBreak) {
					return
				}
				q, err := new(dns.Msg).SetQuestion(dns.Fqdn(name(i)), dns.TypeA).Pack()
				if err == nil {
					_, err = conn.Write(q)
				}
				if err != nil {
					errs[worker] = fmt.Errorf("flood from %s: %w", from.Addr, err)
					return
				}
				out.Add(1)
			}
		})
	}
	wg.Wait()
	return int(out.Load()), errors.Join(errs[:]...)
}

// Probe reports whether this host lets a socket send from addr: nil when it does. Linux owns all of 127.0.0.0/8,
// other systems only 127.0.0.1.
func Probe(addr netip.Addr) error {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
	if err != nil {
		return fmt.Errorf("send from %s: %w", addr, err)
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("send from %s: %w", addr, err)
	}
	return nil
}

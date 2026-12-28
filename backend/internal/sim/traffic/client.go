// Package traffic sends the DNS questions of the simulated home network: every device asks from its own addresses,
// the everyday mix plus the staged scenarios.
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
)

const (
	askTimeout = 5 * time.Second
	udpSize    = 1232

	// Without the breaks most of a flood would overflow the server's socket buffer and never reach the server.
	floodSockets = 4
	floodBurst   = 100 // questions of one socket
	floodBreak   = time.Millisecond
)

// Asker sends one question from an address of a device and returns the answer's rcode.
type Asker interface {
	Ask(ctx context.Context, from netip.Addr, name string, qtype uint16, tcp bool) (rcode int, err error)
}

// Flooder is what an Asker may implement to ask faster than the answers come.
type Flooder interface {
	// Flood sends n questions from an address, for the addresses of name(0) to name(n-1) in any order, and waits for no
	// answer: many may never reach the server. It returns early when ctx ends, which is no error.
	Flood(ctx context.Context, from netip.Addr, n int, name func(i int) string) (sent int, err error)
}

// asker is the Asker that sends over the network.
type asker struct {
	server4, server6 string
	timeout          time.Duration
}

// NewAsker returns the network Asker. server4 ("192.168.1.1:53") answers what comes from an IPv4 address, server6
// ("[fd7a:6c61:6e00:1::1]:53") what comes from an IPv6 one. Every question goes out on a socket of its own, bound to
// the address it is from: the host has to have it.
func NewAsker(server4, server6 string) Asker {
	return &asker{server4: server4, server6: server6, timeout: askTimeout}
}

// server returns the one that answers an address of from's family.
func (a *asker) server(from netip.Addr) string {
	if from.Is6() {
		return a.server6
	}
	return a.server4
}

// Ask implements Asker.
func (a *asker) Ask(
	ctx context.Context, from netip.Addr, name string, qtype uint16, tcp bool,
) (rcode int, err error) {
	local := netip.AddrPortFrom(from, 0)
	c := dns.Client{
		Net:     "udp",
		Dialer:  &net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(local), Timeout: a.timeout},
		Timeout: a.timeout,
	}
	if tcp {
		c.Net = "tcp"
		c.Dialer.LocalAddr = net.TCPAddrFromAddrPort(local)
	}
	conn, err := c.DialContext(ctx, a.server(from))
	if err != nil {
		return 0, fmt.Errorf("dial from %s: %w", from, err)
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
		return 0, fmt.Errorf("ask from %s: %w", from, err)
	}
	return r.Rcode, nil
}

// Flood implements Flooder. The answers stay unread, the kernel drops them with the socket.
func (a *asker) Flood(
	ctx context.Context, from netip.Addr, n int, name func(i int) string,
) (sent int, err error) {
	d := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(from, 0)), Timeout: a.timeout}
	var (
		wg   sync.WaitGroup
		errs [floodSockets]error
		out  atomic.Int64
	)
	for worker := range floodSockets {
		wg.Go(func() {
			conn, err := d.DialContext(ctx, "udp", a.server(from))
			if err != nil {
				if ctx.Err() == nil {
					errs[worker] = fmt.Errorf("dial from %s: %w", from, err)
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
					errs[worker] = fmt.Errorf("flood from %s: %w", from, err)
					return
				}
				out.Add(1)
			}
		})
	}
	wg.Wait()
	return int(out.Load()), errors.Join(errs[:]...)
}

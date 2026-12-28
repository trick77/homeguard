// Package lan gives the simulator a home network of its own: a user and network namespace, which needs no root, with
// the addresses of the router and the devices and a neighbour table that holds the devices' MAC addresses. The
// namespace has no route out, nothing in it can leave the machine.
//
// Linux only: elsewhere everything but Inside and Forward fails.
package lan

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
)

// insideEnv marks the process Reexec started.
const insideEnv = "SIM_LAN_INSIDE"

// Host is one address of a device and the MAC address the neighbour table has for it.
type Host struct {
	Addr netip.Addr
	MAC  string
}

// LAN is the network Setup made. Its methods are safe for concurrent use.
type LAN struct {
	routers []netip.Prefix // never changes
}

// Inside reports whether this process is the one Reexec started.
func Inside() bool { return os.Getenv(insideEnv) != "" }

// Forward accepts connections on l until ctx ends, which is no error, and pipes each to a TCP connection of its own to
// the address to. It is for a listener that was opened outside the namespace and inherited: a socket stays in the
// namespace it was made in. A connection that finds nobody at to is closed. Forward closes l, and returns once all
// connections are closed.
func Forward(ctx context.Context, l net.Listener, to string) error {
	ctx, cancel := context.WithCancel(ctx)
	var pipes sync.WaitGroup
	defer pipes.Wait()
	defer cancel() // before the wait: an accept that failed ends the open connections too
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	defer func() { _ = l.Close() }()

	for {
		client, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		pipes.Go(func() { forward(ctx, client, to) })
	}
}

// forward pipes client to a new connection to the address to, until both directions or ctx end.
func forward(ctx context.Context, client net.Conn, to string) {
	defer func() { _ = client.Close() }()
	var d net.Dialer
	server, err := d.DialContext(ctx, "tcp", to)
	if err != nil {
		return
	}
	defer func() { _ = server.Close() }()
	closeBoth := func() {
		_ = client.Close()
		_ = server.Close()
	}
	defer context.AfterFunc(ctx, closeBoth)()

	var copies sync.WaitGroup
	for _, way := range [][2]net.Conn{{server, client}, {client, server}} {
		copies.Go(func() {
			dst, src := way[0], way[1]
			_, err := io.Copy(dst, src)
			// The end of one direction leaves the other open. A broken one ends both: the server would go on sending to
			// a browser that is gone.
			half, ok := dst.(interface{ CloseWrite() error })
			if err != nil || !ok || half.CloseWrite() != nil {
				closeBoth()
			}
		})
	}
	copies.Wait()
}

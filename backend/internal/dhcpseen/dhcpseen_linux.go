package dhcpseen

import (
	"context"
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/net/bpf"
)

// Listen hands the requests that arrive at an interface to heard, one at a time, until ctx ends.
func Listen(ctx context.Context, index int, heard func(Request)) error {
	const allIPv4 = 0x0008 // ETH_P_IP in network order
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open a packet socket: %w", err)
	}
	defer func() { _ = syscall.Close(fd) }()
	raw, err := bpf.Assemble(filter)
	if err != nil {
		return err
	}
	program := make([]syscall.SockFilter, 0, len(raw))
	for _, i := range raw {
		program = append(program, syscall.SockFilter{Code: i.Op, Jt: i.Jt, Jf: i.Jf, K: i.K})
	}
	timeout := syscall.NsecToTimeval(readTimeout.Nanoseconds())
	// Bound last: nothing comes in before the filter is there.
	if err := errors.Join(
		syscall.AttachLsf(fd, program), //nolint:staticcheck // what stands in for it is not a dependency yet
		syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout),
		syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: allIPv4, Ifindex: index}),
	); err != nil {
		return fmt.Errorf("set up a packet socket: %w", err)
	}
	buf := make([]byte, snapLen)
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
			continue
		case err != nil:
			return fmt.Errorf("read a packet: %w", err)
		}
		if r, ok := parse(buf[:n]); ok {
			heard(r)
		}
	}
	return nil
}

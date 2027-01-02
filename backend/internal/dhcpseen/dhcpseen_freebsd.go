//nolint:staticcheck // syscall's BPF calls are deprecated for packages that are no dependency
package dhcpseen

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/net/bpf"
)

// Listen hands the requests that arrive at an interface to heard, one at a time, until ctx ends. Not promiscuous: they
// are sent to everybody, or to this host.
func Listen(ctx context.Context, index int, heard func(Request)) error {
	i, err := net.InterfaceByIndex(index)
	if err != nil {
		return err
	}
	fd, err := syscall.Open("/dev/bpf", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open /dev/bpf: %w", err)
	}
	defer func() { _ = syscall.Close(fd) }()
	raw, err := bpf.Assemble(filter)
	if err != nil {
		return err
	}
	program := make([]syscall.BpfInsn, 0, len(raw))
	for _, i := range raw {
		program = append(program, syscall.BpfInsn{Code: i.Op, Jt: i.Jt, Jf: i.Jf, K: i.K})
	}
	timeout := syscall.NsecToTimeval(readTimeout.Nanoseconds())
	// The filter first: nothing else comes in.
	if err := errors.Join(
		syscall.SetBpf(fd, program),
		syscall.SetBpfTimeout(fd, &timeout),
		syscall.SetBpfImmediate(fd, 1),
		syscall.SetBpfInterface(fd, i.Name),
	); err != nil {
		return fmt.Errorf("listen on %s: %w", i.Name, err)
	}
	// A read has to ask for exactly that much.
	size, err := syscall.BpfBuflen(fd)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", i.Name, err)
	}
	buf := make([]byte, size)
	for ctx.Err() == nil {
		n, err := syscall.Read(fd, buf)
		switch {
		case errors.Is(err, syscall.EINTR), errors.Is(err, syscall.EAGAIN):
			continue
		case err != nil:
			return fmt.Errorf("read from %s: %w", i.Name, err)
		}
		for frame := range frames(buf[:max(n, 0)]) { // 0: the timeout
			if r, ok := parse(frame); ok {
				heard(r)
			}
		}
	}
	return nil
}

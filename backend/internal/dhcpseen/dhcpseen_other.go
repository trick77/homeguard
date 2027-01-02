//go:build !linux && !freebsd

package dhcpseen

import "context"

// Listen hears nothing: only Linux and FreeBSD are supported.
func Listen(ctx context.Context, _ int, _ func(Request)) error {
	<-ctx.Done()
	return nil
}

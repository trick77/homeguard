//go:build freebsd || linux

package dhcpseen

import "time"

// readTimeout is how long a read waits, and with it how late the end of the context is noticed.
const readTimeout = time.Second

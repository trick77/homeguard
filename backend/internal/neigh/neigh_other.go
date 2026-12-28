//go:build !linux && !freebsd

package neigh

import "net/netip"

// readTable returns an empty table: only Linux and FreeBSD are supported,
// elsewhere every address stays a device of its own.
func readTable() (map[netip.Addr]string, error) {
	return map[netip.Addr]string{}, nil
}

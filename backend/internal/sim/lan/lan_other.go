//go:build !linux

package lan

import (
	"context"
	"errors"
	"net/netip"
	"os"
)

var errLinuxOnly = errors.New("the simulated network runs on Linux only")

// Available reports why this host cannot run the simulated LAN: it is not Linux.
func Available() error { return errLinuxOnly }

// Reexec fails: Linux only.
func Reexec(context.Context, []string, []string, []*os.File) (exitCode int, err error) {
	return 0, errLinuxOnly
}

// LAN is never made here: Linux only.
type LAN struct{}

// Setup fails: Linux only.
func Setup(context.Context, []netip.Prefix, []Host) (*LAN, error) { return nil, errLinuxOnly }

// AddAddr fails: Linux only.
func (l *LAN) AddAddr(context.Context, netip.Addr) error { return errLinuxOnly }

// AddOutside fails: Linux only.
func (l *LAN) AddOutside(context.Context, netip.Addr, int) error { return errLinuxOnly }

// AddNeighbour fails: Linux only.
func (l *LAN) AddNeighbour(context.Context, netip.Addr, string) error { return errLinuxOnly }

// Package neigh maps IP addresses to link-layer addresses with the host's
// neighbour table (ARP and NDP), so a device that uses several addresses can be
// recognised as one.
package neigh

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// maxAge is how long one read of the table serves lookups. A device keeps its
// MAC address, so being this far behind only delays recognising a new address.
const maxAge = 30 * time.Second

// missAge is how old the read may be when it does not hold an address: that one
// may just have appeared, and waiting maxAge would make it a device of its own.
// Not at once: some hosts never list their clients, and each query would miss.
const missAge = 2 * time.Second

// Table caches the host's neighbour table: lookups happen on the DNS path,
// which must not make a system call per query.
type Table struct {
	read func() (map[netip.Addr]string, error)
	now  func() time.Time

	mu      sync.Mutex
	entries map[netip.Addr]string
	triedAt time.Time // last read, failed ones included; zero before the first
}

// New returns a table that is first read by the first Lookup.
func New() *Table {
	return &Table{read: readTable, now: time.Now}
}

// Lookup returns the link-layer address of ip, lower-case colon-separated hex,
// ok=false when the table does not hold it or cannot be read. Never blocks on
// the network; safe for concurrent use.
func (t *Table) Lookup(ip netip.Addr) (mac string, ok bool) {
	ip = normalize(ip)

	// Held during the read, so that concurrent lookups share it.
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	mac, ok = t.entries[ip]
	limit := maxAge
	if !ok {
		limit = missAge
	}
	if t.triedAt.IsZero() || now.Sub(t.triedAt) >= limit {
		// Set for a failed read too: a host that denies access would otherwise
		// be asked again on every query.
		t.triedAt = now
		if entries, err := t.read(); err == nil {
			t.entries = entries
			mac, ok = entries[ip]
		}
	}
	return mac, ok
}

// entry is the one rule, on every system, for what ties an IP address to a
// device. ok is false for the rest: an unresolved neighbour has no MAC address
// or an all-zero one, and a group address (multicast, broadcast) is no device.
func entry(ip, mac []byte) (addr netip.Addr, hw string, ok bool) {
	addr, valid := netip.AddrFromSlice(ip)
	if !valid || len(mac) != 6 || [6]byte(mac) == [6]byte{} || mac[0]&1 != 0 {
		return netip.Addr{}, "", false
	}
	return normalize(addr), net.HardwareAddr(mac).String(), true
}

// normalize gives an address one spelling: a dual-stack socket reports IPv4
// clients as mapped IPv6 addresses, and link-local ones with a zone.
func normalize(ip netip.Addr) netip.Addr {
	return ip.Unmap().WithZone("")
}

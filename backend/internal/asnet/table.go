package asnet

import (
	"bytes"
	"cmp"
	"net/netip"
	"slices"
)

// table finds the smallest prefix around an address. Sorted rows per length, not a tree: half a million prefixes are 11
// MB that way.
type table struct {
	v4 [33][]row
	v6 [129][]row
}

type row struct {
	addr [16]byte
	asn  uint32
}

type match struct {
	prefix netip.Prefix
	asn    uint32
	shared bool // another network has the same prefix
}

// of returns the rows per length of a's family.
func (t *table) of(a netip.Addr) [][]row {
	if a.Is4() {
		return t.v4[:]
	}
	return t.v6[:]
}

func (t *table) add(p netip.Prefix, asn uint32) {
	if p.Bits() == 0 {
		return // a leaked default route: it would be around every address
	}
	p = p.Masked()
	rows := &t.of(p.Addr())[p.Bits()]
	*rows = append(*rows, row{p.Addr().As16(), asn})
}

// sort is due after the last add and before the first find.
func (t *table) sort() {
	for _, family := range [][][]row{t.v4[:], t.v6[:]} {
		for bits, rows := range family {
			slices.SortFunc(rows, func(a, b row) int {
				return cmp.Or(bytes.Compare(a.addr[:], b.addr[:]), cmp.Compare(a.asn, b.asn))
			})
			family[bits] = slices.Clip(slices.Compact(rows))
		}
	}
}

func (t *table) len() (n int) {
	for _, family := range [][][]row{t.v4[:], t.v6[:]} {
		for _, rows := range family {
			n += len(rows)
		}
	}
	return n
}

func (t *table) find(a netip.Addr) (match, bool) {
	a = a.Unmap().WithZone("")
	for bits, rows := range slices.Backward(t.of(a)) {
		if len(rows) == 0 {
			continue
		}
		p, err := a.Prefix(bits)
		if err != nil {
			return match{}, false // not an address
		}
		addr := p.Addr().As16()
		i, ok := slices.BinarySearchFunc(rows, addr, func(r row, addr [16]byte) int {
			return bytes.Compare(r.addr[:], addr[:])
		})
		if ok {
			return match{prefix: p, asn: rows[i].asn, shared: i+1 < len(rows) && rows[i+1].addr == addr}, true
		}
	}
	return match{}, false
}

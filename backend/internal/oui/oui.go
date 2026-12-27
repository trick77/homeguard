// Package oui names the vendor of a MAC address from an embedded copy of the
// IEEE MA-L registry.
//
// Refresh the copy, from backend/:
//
//	go run ./internal/oui/gen
package oui

import (
	_ "embed"
	"fmt"
	"net"
	"strings"
)

// table holds one "AABBCC<TAB>Name" line per prefix, sorted by prefix. It is
// searched in place: parsed into a map it would take several times the memory.
//
//go:embed oui.txt
var table string

const prefixLen = 6

// Vendor names the vendor the MAC's first three bytes are assigned to. ok is
// false for an invalid, an unknown and a locally administered MAC.
func Vendor(mac string) (name string, ok bool) {
	hw, ok := parse(mac)
	if !ok || local(hw) {
		return "", false
	}
	return search(table, fmt.Sprintf("%02X%02X%02X", hw[0], hw[1], hw[2]))
}

// Random reports whether the MAC is locally administered, which is how phones
// and laptops mark the addresses they make up per network.
func Random(mac string) bool {
	hw, ok := parse(mac)
	return ok && local(hw)
}

// parse accepts 48-bit addresses only; net.ParseMAC also takes longer ones.
func parse(mac string) (net.HardwareAddr, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	return hw, err == nil && len(hw) == 6
}

func local(hw net.HardwareAddr) bool { return hw[0]&0x02 != 0 }

// search is a binary search over byte offsets. lo and hi always stand at the
// start of a line or at the end of the text.
func search(text, prefix string) (string, bool) {
	lo, hi := 0, len(text)
	for lo < hi {
		mid := lo + (hi-lo)/2
		start := lo + strings.LastIndexByte(text[lo:mid], '\n') + 1
		end, next := hi, hi
		if i := strings.IndexByte(text[start:hi], '\n'); i >= 0 {
			end, next = start+i, start+i+1
		}
		key, name, _ := strings.Cut(text[start:end], "\t")
		switch {
		case key == prefix:
			return name, true
		case key < prefix:
			lo = next
		default:
			hi = start
		}
	}
	return "", false
}

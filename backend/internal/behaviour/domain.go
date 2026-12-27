package behaviour

import (
	"math"
	"net/netip"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

// Registrable returns the domain a normalized name (lower case, no trailing dot) is registered under. It is false for
// what nobody registers: a single label, a reverse name, an address, a public suffix itself.
func Registrable(name string) (domain string, ok bool) {
	if !strings.Contains(name, ".") || strings.HasSuffix(name, ".arpa") {
		return "", false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", false
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(name)
	return d, err == nil
}

// Under says whether name is one of the domains or below one; all of them normalized.
func Under(name string, domains []string) bool {
	for _, d := range domains {
		if d == "" {
			continue
		}
		if rest, ok := strings.CutSuffix(name, d); ok && (rest == "" || strings.HasSuffix(rest, ".")) {
			return true
		}
	}
	return false
}

// Entropy is the Shannon entropy of s in bits per character, 0 for an empty string.
func Entropy(s string) float64 {
	n := float64(utf8.RuneCountInString(s))
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	var bits float64
	for _, c := range counts {
		p := float64(c) / n
		bits -= p * math.Log2(p)
	}
	return bits
}

// Prefix returns the labels of name before its registrable domain with the dots removed: data in a lookup may be
// spread over several labels. It is empty when there are none or name is not under registrable.
func Prefix(name, registrable string) string {
	rest, ok := strings.CutSuffix(name, "."+registrable)
	if !ok {
		return ""
	}
	return strings.ReplaceAll(rest, ".", "")
}

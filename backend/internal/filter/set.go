// Package filter decides which domains are blocked: it parses blocklists, keeps them fresh and matches names.
package filter

import (
	"bufio"
	"io"
	"net/netip"
	"strings"
)

// Set holds the rules of one list.
type Set struct {
	exact       map[string]struct{}
	suffix      map[string]struct{} // the domain and everything below it
	allowSuffix map[string]struct{}
	skipped     int
}

func newSet() *Set {
	return &Set{exact: map[string]struct{}{}, suffix: map[string]struct{}{}, allowSuffix: map[string]struct{}{}}
}

// Domains is a Set blocking every name in domains and everything below it.
func Domains(domains []string) *Set {
	s := newSet()
	for _, d := range domains {
		s.suffix[d] = struct{}{}
	}
	return s
}

// Rules is the number of rules in use.
func (s *Set) Rules() int { return len(s.exact) + len(s.suffix) + len(s.allowSuffix) }

// Skipped is the number of lines that are no DNS rule: cosmetic filters, regular expressions, unknown modifiers.
func (s *Set) Skipped() int { return s.skipped }

// blocks returns the rule that blocks name, "" for none.
func (s *Set) blocks(name string) string {
	if _, ok := s.exact[name]; ok {
		return name
	}
	return matchSuffix(s.suffix, name)
}

func (s *Set) allows(name string) string { return matchSuffix(s.allowSuffix, name) }

func matchSuffix(m map[string]struct{}, name string) string {
	for {
		if _, ok := m[name]; ok {
			return name
		}
		_, parent, ok := strings.Cut(name, ".")
		if !ok {
			return ""
		}
		name = parent
	}
}

// Parse reads a blocklist. Three formats, mixed freely: hosts lines ("0.0.0.0 a.example"), plain domains, and
// "||a.example^" rules with "@@" exceptions. The first two match the name alone, the last and "*.a.example" also
// everything below it. A line that needs more than a domain name to decide is skipped, never guessed at.
func Parse(r io.Reader) (*Set, error) {
	s := newSet()
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		s.add(sc.Text())
	}
	return s, sc.Err()
}

func (s *Set) add(line string) {
	line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	if line == "" || strings.ContainsRune("#![", rune(line[0])) {
		return
	}
	if rule, ok := strings.CutPrefix(line, "@@"); ok {
		s.addRule(s.allowSuffix, rule)
		return
	}
	if strings.HasPrefix(line, "||") {
		s.addRule(s.suffix, line)
		return
	}
	if i := strings.Index(line, " #"); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if ip, err := netip.ParseAddr(fields[0]); err == nil {
		s.addHosts(ip, fields[1:])
		return
	}
	if len(fields) != 1 {
		s.skipped++
		return
	}
	if d, ok := strings.CutPrefix(fields[0], "*."); ok {
		s.addName(s.suffix, d)
		return
	}
	s.addExact(fields[0])
}

// addRule adds "||name^", with nothing or "$important" behind it.
func (s *Set) addRule(to map[string]struct{}, rule string) {
	body, ok := strings.CutPrefix(rule, "||")
	name, tail, found := strings.Cut(body, "^")
	if !ok || !found || (tail != "" && tail != "|" && tail != "$important") {
		s.skipped++
		return
	}
	s.addName(to, strings.TrimPrefix(name, "*."))
}

// addHosts adds a hosts line; one that points somewhere else is a rewrite, not a block.
func (s *Set) addHosts(ip netip.Addr, names []string) {
	if !ip.IsUnspecified() && !ip.IsLoopback() {
		s.skipped++
		return
	}
	for _, n := range names {
		// Every hosts file names the machine itself: localhost, ip6-loopback, 0.0.0.0.
		if _, err := netip.ParseAddr(n); err == nil || !strings.Contains(n, ".") || n == "localhost.localdomain" {
			continue
		}
		s.addExact(n)
	}
}

func (s *Set) addExact(name string) {
	if !strings.Contains(name, ".") {
		s.skipped++
		return
	}
	s.addName(s.exact, name)
}

func (s *Set) addName(to map[string]struct{}, name string) {
	name = Normalize(name)
	if !ValidName(name) {
		s.skipped++
		return
	}
	to[name] = struct{}{}
}

// Normalize is name in lower case without the root dot, the form every rule and lookup uses.
func Normalize(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// ValidName reports whether a normalized name is one a DNS rule can hold (punycode for anything beyond ASCII).
func ValidName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

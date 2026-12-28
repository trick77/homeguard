// Package filter decides which domains are blocked: it parses blocklists, keeps them fresh and matches names.
package filter

import (
	"bufio"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// scope says which names a rule for a domain covers.
type scope uint8

const (
	self  scope = 1 << iota // the domain itself
	under                   // everything below it
)

type rules map[string]scope

// match returns the domain of the rule covering name, "" for none.
func (r rules) match(name string) string {
	for want := self; ; want = under {
		if r[name]&want != 0 {
			return name
		}
		// The next label up; a parent's rule has to cover what is below it.
		_, parent, ok := strings.Cut(name, ".")
		if !ok {
			return ""
		}
		name = parent
	}
}

// Set holds the rules of one list. The important ones win over every other list's exceptions.
type Set struct {
	block, allow                   rules
	importantBlock, importantAllow rules
	skipped                        int
	published                      time.Time
}

func newSet() *Set {
	return &Set{block: rules{}, allow: rules{}, importantBlock: rules{}, importantAllow: rules{}}
}

// domains covers every name in names and everything below it.
func domains(names []string) rules {
	r := rules{}
	for _, d := range names {
		r[d] = self | under
	}
	return r
}

// Rules is the number of rules in use.
func (s *Set) Rules() int {
	return len(s.block) + len(s.allow) + len(s.importantBlock) + len(s.importantAllow)
}

// Skipped is the number of lines that are no DNS rule: cosmetic filters, regular expressions, unknown modifiers.
func (s *Set) Skipped() int { return s.skipped }

// Published is when the list's maintainer made this version, as the comments ahead of its first rule say; zero when they
// do not.
func (s *Set) Published() time.Time { return s.published }

// Parse reads a blocklist. Three formats, mixed freely: hosts lines ("0.0.0.0 a.example"), plain domains, and
// "||a.example^" rules with "@@" exceptions and "$important". The first two match the name alone, "||a.example^" and
// "*.a.example" also everything below it, "||*.a.example^" only that. A line that needs more than a domain name to
// decide is skipped, never guessed at.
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
		// Below the first rule a merged list quotes the dates of its sources.
		if s.published.IsZero() && s.Rules() == 0 {
			s.published = published(line)
		}
		return
	}
	if rule, ok := strings.CutPrefix(line, "@@"); ok {
		s.addRule(s.allow, s.importantAllow, rule)
		return
	}
	if strings.HasPrefix(line, "||") {
		s.addRule(s.block, s.importantBlock, line)
		return
	}
	fields := strings.Fields(cutComment(line))
	if ip, err := netip.ParseAddr(fields[0]); err == nil {
		s.addHosts(ip, fields[1:])
		return
	}
	if len(fields) != 1 {
		s.skipped++
		return
	}
	if d, ok := strings.CutPrefix(fields[0], "*."); ok {
		s.addName(s.block, d, self|under)
		return
	}
	s.addExact(fields[0])
}

// cutComment ends line at the first # behind white space: words of a comment must not count as names.
func cutComment(line string) string {
	space := false
	for i, c := range line {
		if c == '#' && space {
			return line[:i]
		}
		space = unicode.IsSpace(c)
	}
	return line
}

// addRule adds "||name^", with nothing or "$important" behind it.
func (s *Set) addRule(normal, important rules, rule string) {
	body, ok := strings.CutPrefix(rule, "||")
	name, tail, found := strings.Cut(body, "^")
	to := normal
	if tail == "$important" || tail == "|$important" {
		to, tail = important, ""
	}
	if !ok || !found || (tail != "" && tail != "|") {
		s.skipped++
		return
	}
	if d, ok := strings.CutPrefix(name, "*."); ok {
		s.addName(to, d, under)
		return
	}
	s.addName(to, name, self|under)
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
	s.addName(s.block, name, self)
}

func (s *Set) addName(to rules, name string, sc scope) {
	name = Normalize(name)
	if !ValidName(name) {
		s.skipped++
		return
	}
	to[name] |= sc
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

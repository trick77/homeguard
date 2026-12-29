package dnsproxy

import "strings"

// decoys are the owner's decoy names, normalized. Never changed once in use.
type decoys map[string]bool

// match returns the decoy that covers a normalized name, "" for none: the name itself or one above it.
func (t decoys) match(name string) string {
	for len(t) > 0 {
		if t[name] {
			return name
		}
		_, base, ok := strings.Cut(name, ".")
		if !ok {
			break
		}
		name = base
	}
	return ""
}

// SetDecoys replaces the owner's decoy names, which are normalized. Each covers everything below it.
func (s *Server) SetDecoys(names []string) {
	t := make(decoys, len(names))
	for _, n := range names {
		t[n] = true
	}
	s.decoys.Store(&t)
}

// LookupDecoy returns the decoy that covers a normalized name for the clients of policy, "" for none.
func (s *Server) LookupDecoy(policy int64, name string) string {
	return s.decoyOf(name, s.opt.Matcher, policy)
}

// decoyOf is "" as well for a name the owner allows.
func (s *Server) decoyOf(name string, by Matcher, policy int64) string {
	decoy := s.decoys.Load().match(name)
	if decoy == "" || ownAllow(by.Match(policy, name)) {
		return ""
	}
	return decoy
}

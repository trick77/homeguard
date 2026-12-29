package dnsproxy

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
)

// rewriteTTL is short: a changed rewrite counts at once, not after the clients' caches expire.
const rewriteTTL = 10

// Rewrite is one answer of the owner's own.
type Rewrite struct {
	Domain string // normalized; a name, or "*.name" for all below it (not the name itself)
	Answer string // an IPv4 or IPv6 address, or a normalized name
}

// rewrite is all the answers of one domain: addresses, or the one name in target.
type rewrite struct {
	rules  []Rewrite // those that answer
	v4, v6 []netip.Addr
	target string
}

// rewrites is never changed once it is in use.
type rewrites struct {
	exact map[string]*rewrite
	below map[string]*rewrite // the wildcards, by the name after "*."
}

func newRewrites(rs []Rewrite) *rewrites {
	t := &rewrites{exact: map[string]*rewrite{}, below: map[string]*rewrite{}}
	for _, r := range rs {
		in, domain := t.exact, r.Domain
		if base, ok := strings.CutPrefix(domain, "*."); ok {
			in, domain = t.below, base
		}
		rw := in[domain]
		if rw == nil {
			rw = &rewrite{}
			in[domain] = rw
		}
		rw.add(r)
	}
	return t
}

// add keeps the rules unambiguous: addresses win over names, the first name over the next.
func (rw *rewrite) add(r Rewrite) {
	a, err := netip.ParseAddr(r.Answer)
	hasAddrs := len(rw.v4)+len(rw.v6) > 0
	if err != nil {
		if !hasAddrs && rw.target == "" {
			rw.target, rw.rules = r.Answer, []Rewrite{r}
		}
		return
	}
	if !hasAddrs {
		rw.target, rw.rules = "", nil
	}
	rw.rules = append(rw.rules, r)
	if a = a.Unmap().WithZone(""); a.Is4() {
		rw.v4 = append(rw.v4, a)
	} else {
		rw.v6 = append(rw.v6, a)
	}
}

// match returns the rewrite of a normalized name, nil for none: its own, else that of the longest wildcard.
func (t *rewrites) match(name string) *rewrite {
	if rw := t.exact[name]; rw != nil {
		return rw
	}
	for {
		_, base, ok := strings.Cut(name, ".")
		if !ok {
			return nil
		}
		if rw := t.below[base]; rw != nil {
			return rw
		}
		name = base
	}
}

// SetRewrites replaces the owner's own answers.
func (s *Server) SetRewrites(rs []Rewrite) { s.rewrites.Store(newRewrites(rs)) }

// LookupRewrite returns the rewrites that answer a normalized name, nil for none.
func (s *Server) LookupRewrite(name string) []Rewrite {
	if rw := s.rewrites.Load().match(name); rw != nil {
		return slices.Clone(rw.rules)
	}
	return nil
}

// rewritten answers name with rw.
func (s *Server) rewritten(
	ctx context.Context, deadline time.Time, req *dns.Msg, name string, rw *rewrite, by Matcher, policy int64,
) (*dns.Msg, decision) {
	if rw.target != "" {
		return s.renamed(ctx, deadline, req, name, rw.target, by, policy)
	}
	m := status(req, dns.RcodeSuccess)
	q := req.Question[0]
	h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: rewriteTTL}
	// All other types exist without data, never the upstream's: a browser would take the real address from the HTTPS
	// record, past the rewrite, or the real IPv6 one next to a rewritten IPv4 one.
	switch q.Qtype {
	case dns.TypeA:
		for _, a := range rw.v4 {
			m.Answer = append(m.Answer, &dns.A{Hdr: h, A: a.AsSlice()})
		}
	case dns.TypeAAAA:
		for _, a := range rw.v6 {
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: h, AAAA: a.AsSlice()})
		}
	}
	return m, decision{result: event.Allowed, rewritten: true}
}

// renamed answers name with a CNAME to target and the target's own answer. Rewrites do not apply to the target: one
// step, so none can loop.
func (s *Server) renamed(
	ctx context.Context, deadline time.Time, req *dns.Msg, name, target string, by Matcher, policy int64,
) (*dns.Msg, decision) {
	treq := req.Copy()
	treq.Question[0].Name = dns.Fqdn(target)
	m, d := s.answer(ctx, deadline, treq, target, by, policy)
	if d.result != event.Allowed {
		return blockedAnswer(req), d
	}
	d.rewritten = true
	m.AuthenticatedData = false // the CNAME is ours, nobody signed it
	if target != name {         // a wildcard's own target: a CNAME to itself is a loop to the client
		q := req.Question[0]
		h := dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: rewriteTTL}
		m.Answer = append([]dns.RR{&dns.CNAME{Hdr: h, Target: treq.Question[0].Name}}, m.Answer...)
	}
	return m, d
}

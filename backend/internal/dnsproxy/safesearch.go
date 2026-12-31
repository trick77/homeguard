package dnsproxy

import (
	"context"
	"log/slog"
	"maps"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/safesearch"
)

// SafeSearch is what Safe Search does for the clients of one policy.
type SafeSearch struct {
	Redirect map[string]string // normalized name -> the provider's safe-search name, normalized too; exact names
	Block    []string          // normalized domains of engines without one; each counts with all below it
	Search   bool              // the lists of class filter.Engines block more of them
}

// SafeSearchOutcome is what LookupSafeSearch found: the provider's safe-search name, or the blocked domain; both ""
// for none, and Search then says whether the lists of class filter.Engines count, see ListedEngine.
type SafeSearchOutcome struct {
	Redirect string
	Block    string
	Search   bool
}

// safeTable is the Safe Search of one policy. It is never changed once it is in use; nil is none.
type safeTable struct {
	redirect map[string]string
	block    map[string]bool
	search   bool
}

// safeTables are those of every policy.
type safeTables map[int64]*safeTable

// of returns the table of policy, an unknown one counts as filter.DefaultPolicy, as in the filter.
func (ts safeTables) of(policy int64) *safeTable {
	if t, ok := ts[policy]; ok {
		return t
	}
	return ts[filter.DefaultPolicy]
}

// find looks a normalized name up. The redirect comes first: an engine's safe name may be the exception below a
// blocked domain.
func (t *safeTable) find(name string) SafeSearchOutcome {
	if t == nil {
		return SafeSearchOutcome{}
	}
	if target := t.redirect[name]; target != "" {
		return SafeSearchOutcome{Redirect: target}
	}
	for d, ok := name, len(t.block) > 0; ok; _, d, ok = strings.Cut(d, ".") {
		if t.block[d] {
			return SafeSearchOutcome{Block: d}
		}
	}
	return SafeSearchOutcome{Search: t.search}
}

// SetSafeSearch replaces the Safe Search of every policy at once.
func (s *Server) SetSafeSearch(by map[int64]SafeSearch) {
	ts := make(safeTables, len(by))
	for policy, ss := range by {
		t := &safeTable{
			redirect: maps.Clone(ss.Redirect), block: make(map[string]bool, len(ss.Block)), search: ss.Search,
		}
		for _, d := range ss.Block {
			t.block[d] = true
		}
		ts[policy] = t
	}
	s.safeSearch.Store(&ts)
}

// LookupSafeSearch returns what the Safe Search of policy says about a normalized name. The filter is not asked: a
// block of its own, or the owner's allow domain, may still win.
func (s *Server) LookupSafeSearch(policy int64, name string) SafeSearchOutcome {
	return s.safeSearch.Load().of(policy).find(name)
}

// ListedEngine is the verdict of the lists of class filter.Engines that blocks a normalized name, the zero Verdict for
// none. A rule for a domain with a redirected name in it does not count: it would block all else of that provider too,
// its maps and its mail. It hides no narrower rule either.
func ListedEngine(by Matcher, name string) filter.Verdict {
	if v := by.ListedExcept(filter.Engines, name, safesearch.Redirected); v.Blocked {
		return v
	}
	return filter.Verdict{}
}

// redirected answers req with a CNAME to target, the provider's safe-search name, and the target's own addresses: one
// step, without rewrites and Safe Search. v is the verdict on the asked name, a blocking one only while paused.
func (s *Server) redirected(
	ctx context.Context, deadline time.Time, req *dns.Msg, target string, v filter.Verdict, by Matcher, policy int64,
	paused bool,
) (_ *dns.Msg, d decision) {
	q := req.Question[0]
	if q.Qtype != dns.TypeA && q.Qtype != dns.TypeAAAA {
		// Without data, never the upstream's: a browser would take the real address from the HTTPS record.
		return safely(status(req, dns.RcodeSuccess), v, false, false)
	}
	// Only a threat counts here: a nuisance list that knows the target would turn the search off, not make it safe.
	threat := by.Match(policy, target)
	if isThreat(threat) && !paused {
		return s.block(req), blockedBy(threat, false, false)
	}
	treq := req.Copy()
	treq.Question[0].Name = dns.Fqdn(target)
	to := s.poolFor(target)
	m, cached, asked := s.forward(ctx, deadline, to, treq, target)
	defer func() { d.route = to.routeID() }()
	if !isThreat(threat) {
		threat = blockedAlias(m, by, policy)
	}
	if isThreat(threat) && !paused {
		return s.block(req), blockedBy(threat, cached, asked)
	}
	if m.Rcode == dns.RcodeSuccess {
		m.AuthenticatedData = false // the CNAME is ours, nobody signed it
		h := dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: rewriteTTL}
		m.Answer = append([]dns.RR{&dns.CNAME{Hdr: h, Target: treq.Question[0].Name}}, m.Answer...)
	} else {
		// Not NXDOMAIN either: the name exists, and the client may ask again.
		s.opt.Log.Warn("a safe-search name does not resolve, its search engine is unreachable",
			slog.String("name", target), slog.String("rcode", dns.RcodeToString[m.Rcode]))
		m = status(req, dns.RcodeServerFailure)
	}
	if isThreat(threat) && !isThreat(v) {
		return pass(m, threat, cached, asked)
	}
	return safely(m, v, cached, asked)
}

// safely is the decision for an answer Safe Search made. v is a blocking verdict only when a pause covered it.
func safely(m *dns.Msg, v filter.Verdict, cached, asked bool) (*dns.Msg, decision) {
	d := decision{result: event.Allowed, cached: cached, upstream: asked}
	if v.Blocked {
		m, d = pass(m, v, cached, asked)
	}
	d.safeSearch = true
	return m, d
}

func isThreat(v filter.Verdict) bool { return v.Blocked && v.Class == filter.Threat }

// engineBlock is the verdict that blocks name as a search engine without a safe-search name, where found is what find
// says about it; the zero Verdict for none. It counts as a nuisance: a threat would open an incident.
func engineBlock(found SafeSearchOutcome, by Matcher, name string) filter.Verdict {
	rule, listID := found.Block, int64(0)
	if found.Search {
		v := ListedEngine(by, name)
		rule, listID = v.Rule, v.ListID
	}
	if rule == "" {
		return filter.Verdict{}
	}
	return filter.Verdict{Blocked: true, Class: filter.Nuisance, Rule: rule, ListID: listID}
}

// ownAllow reports whether v comes from an allow domain of the owner's, not from the exception of a list.
func ownAllow(v filter.Verdict) bool { return v.Allowed && v.Source == "allow" }

// ownBlock is the verdict of the owner's block domain alone, also where a threat list's went before it; ok is false for
// none.
func ownBlock(v filter.Verdict) (own filter.Verdict, ok bool) {
	if v.OwnBlock != "" {
		return filter.Verdict{Blocked: true, Rule: v.OwnBlock, Source: "block"}, true
	}
	return v, v.Blocked && v.Source == "block"
}

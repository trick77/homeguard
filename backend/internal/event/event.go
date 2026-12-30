// Package event is the neutral contract between the DNS proxy, which reports
// answered queries, and the packages that consume them (query log, incident
// tracker), so that none of them has to import another.
package event

import (
	"net/netip"
	"time"
)

// Result says what became of a query. The values are strings because they
// leave the process, where a number would lose its meaning.
type Result string

const (
	// Allowed is a query no rule stopped.
	Allowed Result = "allowed"
	// AdBlocked is a query stopped as a nuisance.
	AdBlocked Result = "ad_blocked"
	// ThreatBlocked is kept apart from AdBlocked because it points at a
	// client that may need attention.
	ThreatBlocked Result = "threat_blocked"
)

// Event describes one answered query.
type Event struct {
	Time time.Time
	// Client is the asking address, unmapped and without a zone, so that one
	// client always compares equal to itself.
	Client netip.Addr
	// Name is normalized: lower case, no trailing dot.
	Name   string
	Qtype  uint16
	Result Result
	// Passed is the result blocking would have had while it was paused, ""
	// otherwise. Result is then Allowed; ListID and Rule name the rule.
	Passed Result
	// Rewritten is set when one of the owner's rewrites answered.
	Rewritten bool
	// SafeSearch is set when Safe Search made this answer: a redirect to the
	// provider's safe-search name, or the block of a search engine without one.
	SafeSearch bool
	// Decoy is set when the name is one of the owner's decoy names. Result or
	// Passed is then ThreatBlocked and Rule is the decoy.
	Decoy bool
	// Frozen is set when the device is frozen and the name's domain is outside
	// its snapshot. Result is then AdBlocked, or during a pause Allowed with
	// Passed AdBlocked: the freeze would have refused it. Rule is the domain.
	Frozen bool
	// OwnDNS is set when the name belongs to a known encrypted resolver or
	// relay. With Result AdBlocked the profile's "DNS stays here" refused it;
	// with Allowed and Passed AdBlocked it would have (or a list, or the
	// freeze) but for a pause; with Allowed and no Passed the name was only
	// seen.
	OwnDNS bool
	// Service is set when the profile blocks the service the name belongs to.
	// Result is then AdBlocked, or during a pause Allowed with Passed
	// AdBlocked. Rule is the service's domain. Not set in a free time.
	Service bool
	// Banned is set when the device is refused every name. Result is then
	// AdBlocked, also during a pause. Not set for a threat or a decoy.
	Banned bool
	// Rebind is set when a public name led to an address of the home network.
	// Result is then AdBlocked, or during a pause Allowed with Passed
	// AdBlocked. Rule is that address.
	Rebind bool
	// Test is set when the name is that of a detection test: it goes the way of
	// a threat to the owner's channels, but opens no incident.
	Test bool
	// Cached is set when the upstream's answer came from the cache. It is a
	// trait and not a Result: a cached answer can be allowed or blocked.
	Cached bool
	// Upstream is set when an upstream was asked for this answer, also when
	// it failed: the cache had nothing to serve. An answer made here has
	// neither Cached nor Upstream.
	Upstream bool
	Rcode    int
	// ListID is the list that decided, 0 for none or a configured rule.
	ListID int64
	// Rule is the domain of the rule that decided, "" for none.
	Rule string
	// Answer is the first address in the answer, the zero Addr for none.
	Answer   netip.Addr
	Duration time.Duration
}

// Recorder takes events. Record must never block: it is called on the DNS
// path, where waiting delays the client's answer. It may be called from
// several goroutines at once.
type Recorder interface {
	Record(Event)
}

// Func adapts a function to a Recorder.
type Func func(Event)

// Record calls f.
func (f Func) Record(e Event) { f(e) }

type multi []Recorder

func (m multi) Record(e Event) {
	for _, r := range m {
		r.Record(e)
	}
}

// Multi hands every event to each recorder in order. Nil entries are skipped,
// so a caller can pass a recorder that is switched off.
func Multi(rs ...Recorder) Recorder {
	// Copied, so that a caller reusing its slice cannot change the fan-out.
	m := make(multi, 0, len(rs))
	for _, r := range rs {
		if r != nil {
			m = append(m, r)
		}
	}
	return m
}

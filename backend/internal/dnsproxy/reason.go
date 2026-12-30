package dnsproxy

import (
	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
)

// reason says in a few words why d refused the name, "" when it did not. The kind only: the answer travels in the clear,
// and any program on the device can read it. So a decoy counts as a threat, or whoever looks for one would know it.
func (d decision) reason() string {
	switch {
	case d.result == event.ThreatBlocked:
		return "Blocked: threat"
	case d.result != event.AdBlocked:
		return ""
	case d.banned:
		return "Blocked: device banned"
	case d.frozen:
		return "Blocked: device frozen"
	case d.service:
		return "Blocked: service"
	case d.safeSearch:
		return "Blocked: search engine without safe search"
	case d.ownDNS:
		return "Blocked: other DNS resolver"
	case d.rebind:
		return "Blocked: public name with a home address"
	case d.listID == 0:
		return "Blocked: own rule"
	}
	return "Blocked: ads and trackers"
}

// explain adds to resp, a finished answer, why d refused the name (Extended DNS Errors, RFC 8914). Only a client that
// sent an EDNS record can get it.
func explain(resp *dns.Msg, d decision) {
	opt, reason := resp.IsEdns0(), d.reason()
	if opt == nil || reason == "" {
		return
	}
	opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked, ExtraText: reason})
}

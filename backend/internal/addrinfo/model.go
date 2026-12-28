package addrinfo

import (
	"slices"
	"time"
)

// Threat levels of an address. The enumerations here are repeated in the migration's CHECK constraints.
const (
	ThreatClean      = "clean"
	ThreatSuspicious = "suspicious"
	ThreatMalicious  = "malicious"
	ThreatUnknown    = "unknown" // no evidence, not safe
)

var (
	threats = []string{ThreatClean, ThreatSuspicious, ThreatMalicious, ThreatUnknown}
	// reputations of a network, best to worst. One that is not rated has none ("").
	reputations = []string{"pristine", "good", "fair", "shady", "poor", "dirty", "evil"}
)

// Info is what the gateway said about an address. Texts are "" and numbers 0 for unknown; organization and hostname are
// a stranger's text.
// Table: addr_info
type Info struct {
	Address        string    `json:"address"` // as query.answer_ip has it
	CheckedAt      time.Time `json:"checkedAt"`
	Routed         bool      `json:"routed"` // false: no AS is known for it
	ASN            int64     `json:"asn"`
	Organization   string    `json:"organization"`
	ASCountry      string    `json:"asCountry"`
	Category       string    `json:"category"`
	NetworkRole    string    `json:"networkRole"`
	Prefix         string    `json:"prefix"`
	PrefixCountry  string    `json:"prefixCountry"`
	IPClass        string    `json:"ipClass"`
	Hostname       string    `json:"hostname"`
	Threat         string    `json:"threat"` // of the address
	FeedCount      int64     `json:"feedCount"`
	Reputation     string    `json:"reputation"` // of the AS
	FlaggedPercent float64   `json:"flaggedPercent"`
}

// normalize makes i fit the table's constraints: the gateway may leave levels out or add new ones.
func (i *Info) normalize() {
	if !slices.Contains(threats, i.Threat) {
		i.Threat = ThreatUnknown
	}
	if !slices.Contains(reputations, i.Reputation) {
		i.Reputation = ""
	}
}

// Columns selects a Row from addr_info under the alias ai, which may be the right side of a LEFT JOIN.
const Columns = `coalesce(ai.addr, ''), coalesce(ai.checked_at, 0), coalesce(ai.routed, 0), coalesce(ai.asn, 0),
	coalesce(ai.organization, ''), coalesce(ai.as_country, ''), coalesce(ai.category, ''),
	coalesce(ai.network_role, ''), coalesce(ai.prefix, ''), coalesce(ai.prefix_country, ''),
	coalesce(ai.ip_class, ''), coalesce(ai.hostname, ''), coalesce(ai.threat, ''), coalesce(ai.feed_count, 0),
	coalesce(ai.reputation, ''), coalesce(ai.flagged_percent, 0)`

// Row reads Columns.
// Table: addr_info
type Row struct {
	info      Info
	checkedAt int64 // unix ms
}

// Dest is what to scan Columns into.
func (r *Row) Dest() []any {
	i := &r.info
	return []any{
		&i.Address, &r.checkedAt, &i.Routed, &i.ASN, &i.Organization, &i.ASCountry, &i.Category, &i.NetworkRole, &i.Prefix,
		&i.PrefixCountry, &i.IPClass, &i.Hostname, &i.Threat, &i.FeedCount, &i.Reputation, &i.FlaggedPercent,
	}
}

// Info is what was scanned, nil when the join found nothing.
func (r *Row) Info() *Info {
	if r.info.Address == "" {
		return nil
	}
	i := r.info
	i.CheckedAt = time.UnixMilli(r.checkedAt).UTC()
	return &i
}

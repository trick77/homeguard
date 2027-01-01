package store

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// The enumerations below are repeated in the schema's CHECK constraints, but for the columns of query: a new value
// needs a migration too.

// Classes of a blocklist, and of the incidents it raises.
const (
	ClassNuisance = "nuisance"
	ClassThreat   = "threat"
)

// Actions of a rule.
const (
	ActionAllow = "allow"
	ActionBlock = "block"
)

// Results of a query.
const (
	ResultAllowed       = "allowed"
	ResultBlocked       = "blocked" // without being a threat
	ResultThreatBlocked = "threat_blocked"
)

// Notes on a query, most have none (""): a rule would have blocked it but blocking was paused, a rewrite answered it,
// Safe Search made the answer, the name is outside a frozen device's snapshot, the profile's "DNS stays here" refused
// it, it belongs to a service the profile blocks, the device is banned, or it is a public name that led into the home
// network.
const (
	NotePaused     = "paused"
	NoteRewritten  = "rewritten"
	NoteSafeSearch = "safesearch"
	NoteFrozen     = "frozen"
	NoteBypass     = "bypass"
	NoteService    = "service"
	NoteBanned     = "banned"
	NoteRebind     = "rebind"
)

// Kinds of stat_hour, the hourly counters, and what the key of each holds.
const (
	StatQtype           = "qtype"            // the type's number
	StatRcode           = "rcode"            // the code's number
	StatTimeCache       = "time_cache"       // the time class; answers from the cache
	StatTimeUpstream    = "time_upstream"    // the time class; answers an upstream was asked for, see RoutedKey
	StatBlocked         = "blocked"          // the list's id, 0 for the owner's own rules, or one of the ids below
	StatBlockedThreats  = "blocked_threats"  // the list's id, 0 for the owner's own rules
	StatName            = "name"             // the name asked for
	StatUpstreamQueries = "upstream_queries" // the upstream as it is shown, see RoutedKey for all three
	StatUpstreamFailed  = "upstream_failed"  // the same
	StatUpstreamTime    = "upstream_time"    // the upstream as it is shown, a tab, the time class
	StatLimited         = "limited"          // the client's address, "" for the rest
)

const routedPrefix = "route "

// RoutedKey is the key of a time_upstream or upstream_* row for what a DNS route's resolvers were asked, key being the
// one without a route. A key and not a kind of its own: that would rebuild stat_hour for its CHECK, at the start and
// before DNS listens. Route 0 is none and leaves key as it is.
func RoutedKey(route int64, key string) string {
	if route == 0 {
		return key
	}
	return routedPrefix + strconv.FormatInt(route, 10) + " " + key
}

// SplitRoutedKey undoes RoutedKey.
func SplitRoutedKey(key string) (route int64, rest string) {
	tail, ok := strings.CutPrefix(key, routedPrefix)
	if !ok {
		return 0, key
	}
	id, rest, ok := strings.Cut(tail, " ")
	route, err := strconv.ParseInt(id, 10, 64)
	if !ok || err != nil {
		return 0, key
	}
	return route, rest
}

// These stand for a list's id where no list and no rule blocked. Numbers no list gets: the reader skips a key that is
// not one, or is negative.
const (
	StatSafeSearchID int64 = math.MaxInt64     // Safe Search blocked
	StatFrozenID     int64 = math.MaxInt64 - 1 // a frozen device was refused a name
	StatOwnDNSID     int64 = math.MaxInt64 - 2 // a profile's "DNS stays here" refused a name
	StatServiceID    int64 = math.MaxInt64 - 3 // a name of a service the profile blocks
	StatBannedID     int64 = math.MaxInt64 - 4 // a banned device was refused a name
	StatRebindID     int64 = math.MaxInt64 - 5 // a public name that led into the home network
)

// StatKinds are all kinds of stat_hour. Old rows are deleted by kind: one missing here would be kept forever.
var StatKinds = []string{
	StatQtype, StatRcode, StatTimeCache, StatTimeUpstream, StatBlocked, StatBlockedThreats, StatName,
	StatUpstreamQueries, StatUpstreamFailed, StatUpstreamTime, StatLimited,
}

// Slot is the span a row of stat_slot counts.
const Slot = 10 * time.Minute

// Kinds of stat_slot, the counters per Slot. The key is the time class for the two of time, else "".
const (
	SlotAllowed       = ResultAllowed    // every allowed query
	SlotAllowedCached = "allowed_cached" // those of them the cache answered, as cached in query_hour
	SlotBlocked       = ResultBlocked
	SlotThreatBlocked = ResultThreatBlocked
	SlotTimeCache     = StatTimeCache
	SlotTimeUpstream  = StatTimeUpstream
	SlotLimited       = StatLimited // of all clients
)

// TimeClasses are the upper bounds in ms of the classes response times are counted in. Stored rows hold them: a changed
// bound no longer matches the old ones.
var TimeClasses = [...]int64{1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000}

// TimeOver is the class above the last of TimeClasses.
const TimeOver = 5001

// TimeClass returns the class of a duration of ms milliseconds: the lowest bound it does not exceed, else TimeOver.
func TimeClass(ms int64) int64 {
	for _, bound := range TimeClasses {
		if ms <= bound {
			return bound
		}
	}
	return TimeOver
}

// States of an incident.
const (
	IncidentOpen     = "open"
	IncidentResolved = "resolved"
)

// Kinds of an incident: a listed indicator was asked for, or the device's behaviour stood out.
const (
	IncidentKindList      = "list"
	IncidentKindBehaviour = "behaviour"
)

// IncidentOriginLookback is the origin of an incident about a name asked for before a list knew it. A live hit on a list
// has none ("").
const IncidentOriginLookback = "lookback"

// Sources of a frozen device's domains: in its profile when it was frozen, or added by the owner.
const (
	FrozenSnapshot = "snapshot"
	FrozenOwner    = "owner"
)

// BehaviourIndicator is the indicator of every behaviour incident, which has no name to show.
const BehaviourIndicator = "behaviour"

// Kinds of a signal, and of what is normal for a device.
const (
	SignalNewDestination   = "new_destination"
	SignalBeacon           = "beacon"
	SignalNXBurst          = "nx_burst"
	SignalLookupData       = "lookup_data"
	SignalYoungDestination = "young_destination"
	SignalFrozen           = "frozen"
	SignalBypass           = "bypass"
	SignalVPN              = "vpn"
	SignalDomainBurst      = "domain_burst"
)

// States of a signal.
const (
	SignalOpen      = "open"
	SignalDismissed = "dismissed"
	SignalNormal    = "normal"
	SignalEscalated = "escalated"
	SignalExpired   = "expired"
)

// Verdicts of the model on a signal. One it has not rated has none (NULL).
const (
	VerdictLikelyHarmless  = "likely_harmless"
	VerdictUnclear         = "unclear"
	VerdictLikelyMalicious = "likely_malicious"
)

// Kinds of a device, as the model guesses them. One without a guess has the empty kind.
const (
	DeviceKindPhone     = "phone"
	DeviceKindTablet    = "tablet"
	DeviceKindComputer  = "computer"
	DeviceKindTV        = "tv"
	DeviceKindSpeaker   = "speaker"
	DeviceKindCamera    = "camera"
	DeviceKindConsole   = "console"
	DeviceKindPrinter   = "printer"
	DeviceKindAppliance = "appliance"
	DeviceKindNetwork   = "network"
	DeviceKindWearable  = "wearable"
	DeviceKindServer    = "server"
	DeviceKindOther     = "other"
)

// DeviceKinds are all kinds the model can choose from.
var DeviceKinds = []string{
	DeviceKindPhone, DeviceKindTablet, DeviceKindComputer, DeviceKindTV, DeviceKindSpeaker, DeviceKindCamera,
	DeviceKindConsole, DeviceKindPrinter, DeviceKindAppliance, DeviceKindNetwork, DeviceKindWearable, DeviceKindServer,
	DeviceKindOther,
}

// Sources of what is normal for a device: its own learning, or the owner's word.
const (
	NormalLearned = "learned"
	NormalOwner   = "owner"
)

// Kinds of a delivery: what the notification is about.
const (
	DeliveryIncident  = "incident"
	DeliveryStaleList = "stale_list"
	DeliveryDigest    = "digest"
	DeliveryTest      = "test" // of the detection
)

// States of a delivery.
const (
	DeliveryPending = "pending"
	DeliverySent    = "sent"
	DeliveryFailed  = "failed"
)

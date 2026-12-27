package store

// The enumerations below are repeated in the migrations' CHECK constraints: a new value needs a migration too.

// Classes of a blocklist, and of the incidents it raises.
const (
	ClassAds    = "ads"
	ClassThreat = "threat"
)

// Actions of a rule.
const (
	ActionAllow = "allow"
	ActionBlock = "block"
)

// Results of a query.
const (
	ResultAllowed       = "allowed"
	ResultAdBlocked     = "ad_blocked"
	ResultThreatBlocked = "threat_blocked"
)

// Notes on a query, most have none (""): a rule would have blocked it but blocking was paused, or a rewrite answered it.
const (
	NotePaused    = "paused"
	NoteRewritten = "rewritten"
)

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

// BehaviourIndicator is the indicator of every behaviour incident, which has no name to show.
const BehaviourIndicator = "behaviour"

// Kinds of a signal, and of what is normal for a device.
const (
	SignalNewDestination   = "new_destination"
	SignalBeacon           = "beacon"
	SignalNXBurst          = "nx_burst"
	SignalLookupData       = "lookup_data"
	SignalYoungDestination = "young_destination"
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
)

// States of a delivery.
const (
	DeliveryPending = "pending"
	DeliverySent    = "sent"
	DeliveryFailed  = "failed"
)

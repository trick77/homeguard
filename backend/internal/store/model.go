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

// States of an incident.
const (
	IncidentOpen     = "open"
	IncidentResolved = "resolved"
)

// Kinds of a delivery: what the notification is about.
const (
	DeliveryIncident  = "incident"
	DeliveryStaleList = "stale_list"
)

// States of a delivery.
const (
	DeliveryPending = "pending"
	DeliverySent    = "sent"
	DeliveryFailed  = "failed"
)

package device

import "time"

// entry is what the database is known to hold for an address.
// Table: device
type entry struct {
	id      int64
	mac     string // the one the address was last looked up with, "" for none: the device may have others
	stamped time.Time
	policy  int64 // as looked up; Devices.policies is what counts later
}

// claimant is a device that reported a certain name.
// Table: device
type claimant struct {
	id                  int64
	firstSeen, lastSeen int64
	untouched           bool // by the owner: the default policy, no name
	gainless            bool // a merge with it hands nothing over: the default policy, not muted, nothing declared normal
	randomMACs          bool // every one of them, if any
	sameAsOff           bool
}

// undecided is a new device that may be an older one.
// Table: device_claim
type undecided struct {
	id   int64
	keys []string // those an older device reported too
}

// unchecked is a device to ask about.
// Table: device
type unchecked struct {
	id      int64
	keyed   bool     // it can be recognised by a name it reported
	checked int64    // when it last had an outcome or was asked, 0 for never
	ips     []string // the most recent first, never empty
}

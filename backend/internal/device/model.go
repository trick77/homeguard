package device

import (
	"net/netip"
	"time"
)

// entry is what the database is known to hold for an address.
// Table: device
type entry struct {
	id      int64
	mac     string // the one the address was last looked up with, "" for none: the device may have others
	stamped time.Time
	policy  int64 // as looked up; Devices.policies is what counts later
}

// known is what policies and frozen hold of a device: its policy, its frozen domains, whether it is banned and all it
// is recognised by.
// Table: device
type known struct {
	policy int64
	frozen map[string]struct{} // nil: it is not frozen
	banned bool
	macs   []string
	ips    []netip.Addr
}

// claimant is a device that reported a certain name.
// Table: device
type claimant struct {
	id                  int64
	firstSeen, lastSeen int64
	untouched           bool // by the owner: the default policy, no name
	// gainless: a merge with it hands nothing over: the default policy, not muted, frozen or banned, nothing declared
	// normal.
	gainless   bool
	randomMACs bool // every one of them, if any
	sameAsOff  bool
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
	checked int64    // when its names were last settled or it was asked, 0 for never
	ips     []string // the most recent first, never empty
}

// FrozenDomain is a registrable domain a frozen device may still ask for, with everything below it.
// Table: frozen_domain
type FrozenDomain struct {
	Domain  string
	Source  string // store.FrozenSnapshot or store.FrozenOwner
	AddedAt time.Time
}

package device

import "time"

// entry is what the database is known to hold for an address.
// Table: device
type entry struct {
	id      int64
	mac     string // "" for a device without one
	stamped time.Time
	policy  int64 // as looked up; Devices.policies is what counts later
}

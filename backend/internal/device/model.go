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

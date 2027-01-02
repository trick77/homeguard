package identify

import "time"

// DHCP is what a device said when it asked for an address.
// Table: dhcp_seen
type DHCP struct {
	Hostname    string `json:"hostname"`
	VendorClass string `json:"vendorClass"`
	Params      string `json:"params"` // the options it asks for, "1,3,6"
}

// Guess is what a device probably is. At least one of Label and Kind is set, unless there is none.
// Table: device_guess
type Guess struct {
	Label  string // such as "TP-Link Deco X60", "" when only the kind is known
	Kind   string // one of store.DeviceKinds, "" for unknown
	Source string
}

// row is what is stored about a device.
// Table: device_guess
type row struct {
	Found
	tries     int       // looks without a kind in a row, the next one waits the longer
	carried   int       // looks in a row that it answered without all of the evidence
	modelAt   time.Time // zero: never asked
	modelKey  string    // of what it was asked last
	modelKind string    // what it said last, while that still is the guess's kind
}

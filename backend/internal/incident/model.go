package incident

import "time"

// Channel is one place notifications go to. Its URL holds credentials and never leaves the package.
// Table: channel
type Channel struct {
	ID         int64
	Name       string
	Service    string // the URL's scheme, "" when the URL cannot be decrypted
	Enabled    bool
	LastResult string // "ok", "failed", or "" before the first message
	LastError  string
	LastAt     time.Time // zero before the first message
}

// delivery is one message to one channel.
// Table: delivery
type delivery struct {
	id, channelID int64
	kind          string
	title, body   string
	attempts      int
	created       int64 // unix ms; with id and channelID it names the row, as ids alone are reused
	enc           []byte
}

// heldIncident is an incident whose notification waited for the device's window.
// Table: incident
type heldIncident struct {
	id          int64
	indicator   string
	first, last int64
	passed      bool // since it was last told
}

// staleList is a list that stopped updating.
// Table: list
type staleList struct {
	id, updated int64
	url         string
}

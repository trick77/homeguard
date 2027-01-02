package incident

import (
	"time"

	"github.com/trick77/homeguard/internal/store"
)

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

// TestDelivery is what became of a detection test's message on one channel.
// Table: delivery
type TestDelivery struct {
	Channel string
	State   string // as stored: "pending", "sent" or "failed"
	Error   string
}

// heldIncident is an incident whose notification waited for the device's window.
// Table: incident
type heldIncident struct {
	id                int64
	indicator, origin string
	count             int64
	first, last       int64
	asked             int64 // before a list knew the name, 0 for never
	passed            bool  // since it was last told
}

// earlier says whether all there is to tell is that a list knows the name by now: a live hit since counts on it.
func (h heldIncident) earlier() bool { return h.origin == store.IncidentOriginLookback && h.count == 1 }

// openIncident is an open incident about a listed name.
// Table: incident
type openIncident struct {
	id, device int64
	indicator  string
}

// staleList is a list that stopped updating.
// Table: list
type staleList struct {
	id, updated int64
	url         string
}

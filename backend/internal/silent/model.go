package silent

import "time"

// Device is somebody online who does not ask.
// Table: neighbour
type Device struct {
	MAC       string
	IP        string    // the last one
	Name      string    // the device's, else the reverse lookup's, "" for none
	AskedAt   time.Time // zero for never
	FirstSeen time.Time
	LastSeen  time.Time
	Expected  bool // the owner says that it need not ask
}

package lists

import (
	"time"

	"github.com/trick77/homeguard/internal/filter"
)

// row is a list as it is stored.
// Table: list
type row struct {
	id        int64
	catalogID string // "" for the user's own
	name      string // "" for none
	url       string // "" for a pasted one
	pasted    bool   // it has content instead of a URL
	class     filter.Class
	enabled   bool
	rules     int
	updated   *int64 // unix ms, nil: never loaded
	err       string
}

// Policy is what is blocked for the devices in it, besides the threat lists, which count for all.
// Table: policy
type Policy struct {
	ID           int64
	Name         string
	Allow, Block []string  // its own domains, sorted, never nil
	Lists        []int64   // the ads and allow lists it uses, never nil
	PausedUntil  time.Time // zero: not paused, also when it has passed
	SafeSearch   bool
	YouTube      string // a level of package safesearch, "" for off
	KeepDNS      bool   // refuses the names of package owndns
	Devices      int
}

// use is a list that a policy uses.
// Table: policy_list
type use struct{ policy, list int64 }

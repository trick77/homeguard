package lists

import (
	"time"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/services"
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
	enabled   bool // as List.Enabled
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
	Lists        []int64   // the ads and allow lists it uses, never nil; those of classesForAll are never in it
	PausedUntil  time.Time // zero: not paused, also when it has passed
	SafeSearch   bool
	YouTube      string // a level of package safesearch, "" for off
	KeepDNS      bool   // refuses the names of package owndns
	Devices      int

	Services          []string          // ids of package services it blocks, sorted, never nil
	FreeTimes         services.Schedule // when it lets them through, by start, never nil
	ServicesFreeUntil time.Time         // zero: they are blocked now
}

// use is a list that a policy uses.
// Table: policy_list
type use struct{ policy, list int64 }

// policyService is a service a policy blocks.
// Table: policy_service
type policyService struct {
	policy  int64
	service string // an id of package services, maybe one of a later or older version
}

// policyFreeTime is a time a policy lets its services through.
// Table: policy_free_time
type policyFreeTime struct {
	policy   int64
	weekday  int // 1 is Monday
	from, to services.Clock
}

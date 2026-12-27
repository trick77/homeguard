package lists

import "github.com/trick77/homeguard/internal/filter"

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

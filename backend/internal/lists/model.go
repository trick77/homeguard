package lists

import "github.com/trick77/homeguard/internal/filter"

// row is a list as it is stored.
// Table: list
type row struct {
	id        int64
	catalogID string // "" for the user's own
	url       string
	class     filter.Class
	enabled   bool
	rules     int
	updated   *int64 // unix ms, nil: never loaded
	err       string
}

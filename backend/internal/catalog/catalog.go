// Package catalog holds well-known public blocklists to pick from, so nobody has to know their URLs.
package catalog

import (
	_ "embed"
	"encoding/json"
	"slices"
	"sync"

	"github.com/trick77/homeguard/internal/filter"
)

//go:embed catalog.json
var file []byte

// Entry is one blocklist of the catalogue.
type Entry struct {
	ID          string       `json:"id"` // stable: a stored choice may refer to it
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Class       filter.Class `json:"class"`
	URL         string       `json:"url"`
	Recommended bool         `json:"recommended"`
}

var parsed = sync.OnceValue(func() []Entry {
	var es []Entry
	if err := json.Unmarshal(file, &es); err != nil {
		panic("catalog.json: " + err.Error())
	}
	return es
})

// Entries is the catalogue in its order of display; the slice is the caller's.
func Entries() []Entry { return slices.Clone(parsed()) }

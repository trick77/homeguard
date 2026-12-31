package identify

import (
	_ "embed"
	"encoding/json"
	"sync"
)

// hintsFile is kept by hand: names that a platform asks for by itself, to see whether it is online or what time it is.
// Never one that an app or a browser asks for on any platform.
//
//go:embed hints.json
var hintsFile []byte

// Hint is what a name says about the device that asks for it.
type Hint struct {
	Name string `json:"name"` // normalized, the name alone
	Hint string `json:"hint"`
}

// Hints returns all of them. Not to be changed.
var Hints = sync.OnceValue(func() []Hint {
	var hints []Hint
	if err := json.Unmarshal(hintsFile, &hints); err != nil {
		panic("hints.json: " + err.Error())
	}
	return hints
})

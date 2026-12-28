package httpapi

import (
	"net/http"

	"github.com/trick77/homeguard/internal/safesearch"
)

type safeSearchBody struct {
	Enforced []string `json:"enforced"` // search providers
	YouTube  []string `json:"youtube"`  // names a YouTube level redirects
	Blocked  []string `json:"blocked"`  // domains of engines that cannot be enforced, each with all below it
}

func (a api) safeSearch(w http.ResponseWriter, _ *http.Request) error {
	c := safesearch.Entries()
	return ok(w, safeSearchBody{
		Enforced: append([]string{}, c.Enforced...), YouTube: append([]string{}, c.YouTube...),
		Blocked: append([]string{}, c.Blocked...),
	})
}

type safeSearchLookup struct {
	Action   string `json:"action"`   // redirect or block
	Provider string `json:"provider"` // "" for a block
	Target   string `json:"target"`   // the provider's safe-search name, "" for a block
}

// lookupSafeSearch is what a policy's Safe Search does with a normalized name, nil for nothing.
func (a api) lookupSafeSearch(policy int64, name string) *safeSearchLookup {
	o := a.Proxy.LookupSafeSearch(policy, name)
	switch {
	case o.Redirect != "":
		return &safeSearchLookup{Action: "redirect", Provider: safesearch.Provider(o.Redirect), Target: o.Redirect}
	case o.Block != "":
		// The filter's own source: in the answer it may be the name of a list, which could be "allow" too.
		if v := a.Filter.Match(policy, name); v.Allowed && v.Source == "allow" {
			return nil // the owner's allow domain unlocks it
		}
		return &safeSearchLookup{Action: "block"}
	}
	return nil
}

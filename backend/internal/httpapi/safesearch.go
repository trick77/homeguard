package httpapi

import (
	"context"
	"net/http"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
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
	Provider string `json:"provider"` // for a block the name of the list that knows the engine, "" for a built-in one
	Target   string `json:"target"`   // the provider's safe-search name, "" for a block
}

// lookupSafeSearch is what a policy's Safe Search does with a normalized name, nil for nothing.
func (a api) lookupSafeSearch(ctx context.Context, policy int64, name string) (*safeSearchLookup, error) {
	o := a.Proxy.LookupSafeSearch(policy, name)
	if o.Redirect != "" {
		return &safeSearchLookup{
			Action: "redirect", Provider: safesearch.Provider(o.Redirect), Target: o.Redirect,
		}, nil
	}
	var listed filter.Verdict
	if o.Search {
		listed = dnsproxy.ListedEngine(a.Filter, name)
	}
	if o.Block == "" && !listed.Blocked || a.ownAllows(policy, name) {
		return nil, nil //nolint:nilnil // null in the answer
	}
	source, err := a.sourceOf(ctx, listed)
	if err != nil {
		return nil, err
	}
	return &safeSearchLookup{Action: "block", Provider: source}, nil
}

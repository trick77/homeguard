package httpapi

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/filter"
)

func TestSafeSearch_catalogue(t *testing.T) {
	f := signedIn(t)
	raw := f.call("GET", "safesearch", "", 200).Body.String()
	const want = `{"enforced":["Google","Bing","DuckDuckGo","Brave Search","Ecosia"],"youtube":["`
	if !strings.HasPrefix(raw, want) {
		t.Errorf("catalogue = %s, want it to begin with %s", raw, want)
	}
	b := get[safeSearchBody](f, "safesearch")
	if !slices.Contains(b.YouTube, "www.youtube.com") || !slices.Contains(b.Blocked, "startpage.com") {
		t.Errorf("catalogue = %+v", b)
	}
}

func TestPolicies_safeSearch(t *testing.T) {
	f := signedIn(t)
	type choice struct {
		name    string
		search  bool
		youTube string
	}
	want := func(want ...choice) {
		t.Helper()
		var got []choice
		for _, p := range f.policies() {
			got = append(got, choice{p.Name, p.SafeSearch, p.YouTube})
		}
		if !slices.Equal(got, want) {
			t.Errorf("policies = %+v, want %+v", got, want)
		}
	}
	f.call("PUT", "policies/1", `{"safeSearch":true}`, 204)
	want(choice{"Default", true, ""})
	f.call("PUT", "policies/1", `{"youtube":"moderate"}`, 204)
	want(choice{"Default", true, "moderate"})

	// A new one starts with the default's, and is on its own from then on.
	kids := parse[policyBody](t, f.call("POST", "policies", `{"name":"Kids"}`, 201))
	if !kids.SafeSearch || kids.YouTube != "moderate" {
		t.Errorf("new policy = %+v", kids)
	}
	f.call("PUT", "policies/1", `{"safeSearch":false,"youtube":""}`, 204)
	want(choice{"Default", false, ""}, choice{"Kids", true, "moderate"})
	f.call("PUT", "policies/2", `{"name":"Children","youtube":"strict"}`, 204)
	f.call("PUT", "policies/2/rules/chat.example", `{"action":"block"}`, 204)
	want(choice{"Default", false, ""}, choice{"Children", true, "strict"})
	if p := f.policies()[1]; !slices.Equal(p.Block, []string{"chat.example"}) {
		t.Errorf("blocks %v", p.Block)
	}
	f.call("PUT", "policies/2", `{"name":"Teens"}`, 204)
	f.call("PUT", "policies/2", `{"youtube":"Strict"}`, 400)
	want(choice{"Default", false, ""}, choice{"Teens", true, "strict"})
}

func TestLookup_safeSearch(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	f.call("PUT", "policies/2", `{"safeSearch":true,"youtube":"strict"}`, 204)
	lookup := func(policy, name string) lookupBody {
		t.Helper()
		return get[lookupBody](f, "lookup?domain="+name+"&policy="+policy)
	}
	google := &safeSearchLookup{Action: "redirect", Provider: "Google", Target: "forcesafesearch.google.com"}
	block := &safeSearchLookup{Action: "block"}
	for name, want := range map[string]*safeSearchLookup{
		"WWW.Google.ch.":    google,
		"www.youtube.com":   {Action: "redirect", Provider: "YouTube", Target: "restrict.youtube.com"},
		"startpage.com":     block,
		"www.startpage.com": block,
		"x.example":         nil,
	} {
		body := lookupBody{Domain: filter.Normalize(name), Rewrite: []string{}, SafeSearch: want}
		if got := lookup("2", name); !reflect.DeepEqual(got, body) {
			t.Errorf("lookup = %+v with %+v, want %+v with %+v", got, got.SafeSearch, body, want)
		}
		if got := lookup("1", name); got.SafeSearch != nil {
			t.Errorf("%s without Safe Search: %+v", name, got.SafeSearch)
		}
	}
	for path, want := range map[string]string{
		"lookup?policy=2&domain=startpage.com": `"safeSearch":{"action":"block","provider":"","target":""}}`,
		"lookup?policy=1&domain=startpage.com": `"safeSearch":null}`,
	} {
		if raw := f.call("GET", path, "", 200).Body.String(); !strings.HasSuffix(strings.TrimSpace(raw), want) {
			t.Errorf("%s = %s, want it to end with %s", path, raw, want)
		}
	}

	// The exception of a list unlocks nothing, whatever the list is called.
	list := parse[listBody](t, f.call("POST", "lists", `{"content":"startpage.com","class":"allow","name":"allow"}`, 201))
	f.call("PUT", fmt.Sprintf("policies/2/lists/%d", list.ID), `{"enabled":true}`, 204)
	if got := lookup("2", "startpage.com"); got.Source != "allow" || !reflect.DeepEqual(got.SafeSearch, block) {
		t.Errorf("on an allow list: %+v with %+v", got, got.SafeSearch)
	}
	// The owner's allow domain does, but it does not lift a redirect.
	f.call("PUT", "policies/2/rules/startpage.com", `{"action":"allow"}`, 204)
	f.call("PUT", "policies/2/rules/www.google.ch", `{"action":"allow"}`, 204)
	f.call("PUT", "policies/2/rules/www.bing.com", `{"action":"block"}`, 204)
	if got := lookup("2", "www.startpage.com"); got.Source != "allow" || got.SafeSearch != nil {
		t.Errorf("allowed by the owner: %+v with %+v", got, got.SafeSearch)
	}
	if got := lookup("2", "www.google.ch"); got.Source != "allow" || !reflect.DeepEqual(got.SafeSearch, google) {
		t.Errorf("allowed by the owner: %+v with %+v", got, got.SafeSearch)
	}
	// The filter's verdict stands next to it.
	if got := lookup("2", "www.bing.com"); !got.Blocked || got.SafeSearch == nil {
		t.Errorf("blocked by the owner: %+v with %+v", got, got.SafeSearch)
	}
}

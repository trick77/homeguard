package httpapi

import (
	"reflect"
	"testing"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/safesearch"
)

func TestLookup_listedResolver(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	f.call("PUT", "policies/2", `{"keepDns":true,"allow":["ok.resolver.example"],"block":[]}`, 204)
	f.call("POST", "lists", `{"content":"||resolver.example^\n||google^","class":"resolvers","name":"More resolvers"}`, 201)
	for _, tc := range []struct{ query, host, provider string }{
		{"dns.resolver.example&policy=2", "resolver.example", "More resolvers"},
		{"dns.google&policy=2", "dns.google", "Google"}, // the built-in one wins
		{"ok.resolver.example&policy=2", "", ""},
		{"www.example&policy=2", "", ""},
		{"dns.resolver.example&policy=1", "", ""},
	} {
		b := get[lookupBody](f, "lookup?domain="+tc.query)
		if b.KeepDNS != tc.host || b.KeepDNSName != tc.provider || b.Blocked {
			t.Errorf("%s: %+v, want %q of %q", tc.query, b, tc.host, tc.provider)
		}
	}
}

func TestLookup_listedEngine(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	f.call("PUT", "policies/2", `{"allow":["ok.engine.example"],"block":[]}`, 204)
	f.call("POST", "lists", `{"content":"||engine.example^\n||google.com^\n@@||startpage.com^","class":"engines",`+
		`"name":"More engines"}`, 201)
	// Last: a change of the policies would replace it.
	c := safesearch.Choice{Search: true}
	f.proxy.SetSafeSearch(map[int64]dnsproxy.SafeSearch{
		1: {}, 2: {Redirect: safesearch.Redirects(c), Block: safesearch.Blocked(c), Search: true},
	})
	for query, want := range map[string]*safeSearchLookup{
		"www.engine.example&policy=2": {Action: "block", Provider: "More engines"},
		"startpage.com&policy=2":      {Action: "block"},
		"www.google.com&policy=2":     {Action: "redirect", Provider: "Google", Target: "forcesafesearch.google.com"},
		"maps.google.com&policy=2":    nil,
		"ok.engine.example&policy=2":  nil,
		"www.example&policy=2":        nil,
		"www.engine.example&policy=1": nil,
	} {
		if b := get[lookupBody](f, "lookup?domain="+query); !reflect.DeepEqual(b.SafeSearch, want) || b.Blocked {
			t.Errorf("%s: %+v with %+v, want %+v", query, b, b.SafeSearch, want)
		}
	}
}

package httpapi

import (
	"reflect"
	"testing"
)

func TestLookup_listedResolver(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	f.call("PUT", "policies/2", `{"keepDns":true}`, 204)
	f.call("PUT", "policies/2/rules/ok.resolver.example", `{"action":"allow"}`, 204)
	f.call("POST", "lists", `{"content":"||resolver.example^\n||google^","class":"resolvers","name":"More resolvers"}`, 201)
	for _, tc := range []struct {
		query, host, provider string
		byList                bool
	}{
		{"dns.resolver.example&policy=2", "resolver.example", "More resolvers", true},
		{"dns.google&policy=2", "dns.google", "Google", false}, // the built-in one wins
		{"ok.resolver.example&policy=2", "", "", false},
		{"www.example&policy=2", "", "", false},
		{"dns.resolver.example&policy=1", "", "", false},
	} {
		b := get[lookupBody](f, "lookup?domain="+tc.query)
		if b.KeepDNS != tc.host || b.KeepDNSName != tc.provider || b.KeepDNSList != tc.byList || b.Blocked {
			t.Errorf("%s: %+v, want %q of %q, by a list %v", tc.query, b, tc.host, tc.provider, tc.byList)
		}
	}
}

func TestLookup_listedEngine(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	f.call("PUT", "policies/2", `{"safeSearch":true}`, 204)
	f.call("PUT", "policies/2/rules/ok.engine.example", `{"action":"allow"}`, 204)
	f.call("POST", "lists", `{"content":"||engine.example^\n||google.com^\n@@||startpage.com^","class":"engines",`+
		`"name":"More engines"}`, 201)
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

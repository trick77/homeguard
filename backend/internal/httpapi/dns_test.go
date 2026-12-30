package httpapi

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/dnsproxy"
)

// dnsJSON is a good body for PUT dns.
const dnsJSON = `{"rateLimit":50,"rateLimitExempt":["192.168.1.7","10.1.2.3/8","fd00::1"],"cacheSize":500,
	"cacheMinTtl":60,"cacheMaxTtl":3600,"cacheOptimistic":false,"keepQueriesDays":7,"keepHistoryDays":30,
	"rebindProtection":true}`

func TestPause(t *testing.T) {
	f := signedIn(t)
	want := func(body string) {
		t.Helper()
		if got := strings.TrimSpace(f.call("GET", "pause", "", 200).Body.String()); got != body {
			t.Errorf("pause = %s, want %s", got, body)
		}
	}
	want(`{"until":null}`)
	for minutes, until := range map[int]string{5: "12:35", 30: "13:00", 60: "13:30"} {
		body := `{"until":"2026-03-01T` + until + `:00Z"}`
		got := f.call("PUT", "pause", fmt.Sprintf(`{"minutes":%d}`, minutes), 200).Body.String()
		if strings.TrimSpace(got) != body {
			t.Errorf("%d minutes = %s, want %s", minutes, got, body)
		}
		want(body)
	}
	f.call("PUT", "pause", `{"minutes":1440}`, 200)
	want(`{"until":"2026-03-02T12:30:00Z"}`)
	f.call("PUT", "pause", `{"minutes":7}`, 400)
	want(`{"until":"2026-03-02T12:30:00Z"}`)
	if got := strings.TrimSpace(f.call("DELETE", "pause", "", 200).Body.String()); got != `{"until":null}` {
		t.Errorf("resumed = %s", got)
	}
	want(`{"until":null}`)
}

func TestDNSSettings(t *testing.T) {
	f := signedIn(t)
	want := func(path string, body string) {
		t.Helper()
		got, w := get[map[string]any](f, path), map[string]any{}
		f.ok(json.Unmarshal([]byte(body), &w))
		if !reflect.DeepEqual(got, w) {
			t.Errorf("%s = %v, want %v", path, got, w)
		}
	}
	want("dns", `{"rateLimit":50,"rateLimitExempt":[],"cacheSize":10000,"cacheMinTtl":0,"cacheMaxTtl":86400,
		"cacheOptimistic":true,"keepQueriesDays":30,"keepHistoryDays":90,"rebindProtection":false,"queryRows":0,
		"cacheEntries":0}`)
	f.dns.CacheEntries = 7

	for range 5 {
		f.query(time.Minute, nil, "a.example", "allowed", "", nil)
	}
	f.exec(`DELETE FROM query WHERE id <= 2`) // pruned
	const stored = `{"rateLimit":50,"rateLimitExempt":["192.168.1.7","10.0.0.0/8","fd00::1"],"cacheSize":500,
		"cacheMinTtl":60,"cacheMaxTtl":3600,"cacheOptimistic":false,"keepQueriesDays":7,"keepHistoryDays":30,"queryRows":3,
		"rebindProtection":true,"cacheEntries":7}`
	answer := f.call("PUT", "dns", dnsJSON, 200).Body.String()
	want("dns", stored)
	want("dns", answer)
	if len(f.conf) != 1 || !reflect.DeepEqual(f.conf[0], dnsconf.Settings{
		RateLimit: 50, CacheSize: 500, CacheMinTTL: time.Minute, CacheMaxTTL: time.Hour,
		RateLimitExempt: []netip.Prefix{
			netip.MustParsePrefix("192.168.1.7/32"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::1/128"),
		},
		KeepQueries: 7 * day, KeepHistory: 30 * day, RebindProtection: true,
	}) {
		t.Errorf("handed on = %+v", f.conf)
	}

	put := func(key string, value any) string { // dnsJSON with one field changed, nil removes it
		m := map[string]any{}
		f.ok(json.Unmarshal([]byte(dnsJSON), &m))
		if m[key] = value; value == nil {
			delete(m, key)
		}
		body, err := json.Marshal(m)
		f.ok(err)
		return f.call("PUT", "dns", string(body), 400).Body.String()
	}
	for _, key := range []string{
		"rateLimit", "rateLimitExempt", "cacheSize", "cacheMinTtl", "cacheMaxTtl", "cacheOptimistic", "keepQueriesDays",
		"keepHistoryDays", "rebindProtection",
	} {
		if got := put(key, nil); !strings.Contains(got, key) {
			t.Errorf("without %s: %s", key, got)
		}
	}
	for _, tc := range []struct {
		key   string
		value any
		want  string
	}{
		{"rateLimit", -1, "the rate limit is 0 to 10000"},
		{"rateLimitExempt", []string{"router"}, `\"router\" is not an address or a network`},
		{"cacheSize", 1_000_001, "the cache size is 0 to 1000000"},
		{"cacheMinTtl", 3601, "minimum TTL"},
		{"cacheMaxTtl", 59, "maximum TTL"},
		{"keepQueriesDays", 0, "the query log's retention"},
		{"keepHistoryDays", 731, "the history's retention"},
		{"keepQueriesDays", int64(1)<<48 + 7, "the query log's retention"}, // 7 days once it wraps around
	} {
		if got := put(tc.key, tc.value); !strings.Contains(got, tc.want) {
			t.Errorf("%s %v: %s, want %q", tc.key, tc.value, got, tc.want)
		}
	}
	want("dns", stored)
	if len(f.conf) != 1 {
		t.Errorf("a refused change was handed on: %+v", f.conf[1:])
	}
}

func TestClearCache(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "dns/cache/clear", "", 204)
	if f.proxy.cleared != 1 {
		t.Errorf("cleared %d times, want 1", f.proxy.cleared)
	}
}

func TestSearchCache(t *testing.T) {
	f := signedIn(t)
	f.proxy.cache = []dnsproxy.CacheEntry{
		{Name: "a.shop.example", Qtype: 1, Answer: "192.0.2.1", More: 2, State: dnsproxy.CacheFresh, Seconds: 90},
		{Name: "b.shop.example", Qtype: 65280, State: dnsproxy.CacheNoData, Seconds: 5},
	}
	for range 60 {
		f.proxy.cache = append(f.proxy.cache, dnsproxy.CacheEntry{Name: "many.example", Qtype: 1})
	}
	got := strings.TrimSpace(f.call("GET", "dns/cache?search=%20.SHOP.Example.%20", "", 200).Body.String())
	if want := `{"matches":2,"entries":[` +
		`{"name":"a.shop.example","type":"A","answer":"192.0.2.1","more":2,"state":"fresh","seconds":90},` +
		`{"name":"b.shop.example","type":"TYPE65280","answer":"","more":0,"state":"no_data","seconds":5}]}`; got != want {
		t.Errorf("search = %s, want %s", got, want)
	}
	if b := get[cacheSearchBody](f, "dns/cache?search=many"); b.Matches != 60 || len(b.Entries) != 50 {
		t.Errorf("%d matches, %d shown, want 60 and 50", b.Matches, len(b.Entries))
	}
	longest := strings.Repeat("a", 253)
	got = strings.TrimSpace(f.call("GET", "dns/cache?search="+longest, "", 200).Body.String())
	if got != `{"matches":0,"entries":[]}` {
		t.Errorf("no match = %s", got)
	}
	if want := []string{"search .shop.example", "search many", "search " + longest}; !slices.Equal(f.proxy.calls, want) {
		t.Errorf("calls = %q, want %q", f.proxy.calls, want)
	}
	for _, params := range []string{"", "?search=", "?search=%20", "?search=.", "?search=a" + longest} {
		f.call("GET", "dns/cache"+params, "", 400)
	}
	if len(f.proxy.calls) != 3 {
		t.Errorf("a refused search was run: %q", f.proxy.calls[3:])
	}
}

func TestRemoveCached(t *testing.T) {
	f := signedIn(t)
	f.proxy.cache = []dnsproxy.CacheEntry{
		{Name: "one.example", Qtype: 1}, {Name: "one.example", Qtype: 28}, {Name: "one.example", Qtype: 65280},
	}
	for range 60 {
		f.proxy.cache = append(f.proxy.cache, dnsproxy.CacheEntry{Name: "many.example", Qtype: 1})
	}
	for _, tc := range []struct {
		params  string
		removed int
		call    string
	}{
		{"name=ONE.example.&type=AAAA", 1, "remove one.example 28"},
		{"name=one.example&type=AAAA", 0, "remove one.example 28"},
		{"name=one.example&type=TYPE65280", 1, "remove one.example 65280"},
		{"search=%20MANY", 60, "remove all many"},
		{"search=many", 0, "remove all many"},
	} {
		f.proxy.calls = nil
		got := strings.TrimSpace(f.call("DELETE", "dns/cache/entries?"+tc.params, "", 200).Body.String())
		if want := fmt.Sprintf(`{"removed":%d}`, tc.removed); got != want {
			t.Errorf("%s = %s, want %s", tc.params, got, want)
		}
		if !slices.Equal(f.proxy.calls, []string{tc.call}) {
			t.Errorf("%s: calls = %q, want %q", tc.params, f.proxy.calls, tc.call)
		}
	}
	f.proxy.calls = nil
	long := strings.Repeat("a", 254)
	for _, params := range []string{
		"", "search=", "search=%20", "search=.", "search=" + long, "name=one.example", "type=A", "name=&type=A",
		"name=.&type=A", "name=" + long + "&type=A", "name=one.example&type=", "name=one.example&type=NOPE",
		"name=one.example&type=TYPE", "name=one.example&type=TYPE65536", "name=one.example&type=TYPE-1",
		"name=one.example&type=A&search=one", "name=&search=one", "type=A&search=one", "search=&name=one.example&type=A",
	} {
		f.call("DELETE", "dns/cache/entries?"+params, "", 400)
	}
	if len(f.proxy.calls) != 0 || len(f.proxy.cache) != 1 {
		t.Errorf("a refused request reached the proxy: %q", f.proxy.calls)
	}
}

func TestDecoys(t *testing.T) {
	f := signedIn(t)
	trap := parse[decoyBody](t, f.call("POST", "decoys", `{"name":"Trap.example."}`, 201))
	if trap.ID == 0 || trap.Name != "trap.example" {
		t.Errorf("decoy = %+v", trap)
	}
	nas := parse[decoyBody](t, f.call("POST", "decoys", `{"name":"nas"}`, 201))
	if got := get[decoysBody](f, "decoys").Decoys; !slices.Equal(got, []decoyBody{nas, trap}) {
		t.Errorf("decoys = %+v", got)
	}
	// The UI shows the text.
	if got := f.call("POST", "decoys", `{"name":"www.trap.example"}`, 400).Body.String(); !strings.Contains(got,
		"the decoy name trap.example covers www.trap.example already") {
		t.Errorf("answer = %s", got)
	}
	f.call("POST", "rewrites", `{"domain":"nas","answer":"192.0.2.1"}`, 400)

	f.ok(f.lists.SetRules(t.Context(), []string{"ok.trap.example"}, []string{}))
	path := fmt.Sprintf("decoys/%d", trap.ID)
	for _, want := range []map[string]string{
		{"trap.example": "trap.example", "a.trap.example": "trap.example", "ok.trap.example": "", "example": ""},
		{"trap.example": "", "a.trap.example": "", "nas": "nas"},
	} {
		for name, decoy := range want {
			if got := get[lookupBody](f, "lookup?domain="+name).Decoy; got != decoy {
				t.Errorf("lookup of %s = %q, want %q", name, got, decoy)
			}
		}
		if want["nas"] == "" {
			f.call("DELETE", path, "", 204)
		}
	}
	f.call("DELETE", path, "", 404)
}

func TestRewrites(t *testing.T) {
	f := signedIn(t)
	nas := parse[rewriteBody](t, f.call("POST", "rewrites", `{"domain":"NAS.example.","answer":"192.0.2.1"}`, 201))
	if nas.ID == 0 || nas != (rewriteBody{nas.ID, "nas.example", "192.0.2.1"}) {
		t.Errorf("rewrite = %+v", nas)
	}
	f.call("POST", "rewrites", `{"domain":"nas.example","answer":"192.0.2.1"}`, 409)
	f.call("POST", "rewrites", `{"domain":"nas.example","answer":"other.example"}`, 400) // beside an address
	below := parse[rewriteBody](t, f.call("POST", "rewrites", `{"domain":"*.lab.example","answer":"nas.example"}`, 201))
	if got := get[rewritesBody](f, "rewrites").Rewrites; !slices.Equal(got, []rewriteBody{below, nas}) {
		t.Errorf("rewrites = %+v", got)
	}
	if got := get[lookupBody](f, "lookup?domain=x.lab.example").Rewrite; !slices.Equal(got, []string{"nas.example"}) {
		t.Errorf("lookup = %q", got)
	}
	path := fmt.Sprintf("rewrites/%d", below.ID)
	f.call("DELETE", path, "", 204)
	f.call("DELETE", path, "", 404)
	if got := get[rewritesBody](f, "rewrites").Rewrites; !slices.Equal(got, []rewriteBody{nas}) {
		t.Errorf("rewrites = %+v", got)
	}
	if got := get[lookupBody](f, "lookup?domain=x.lab.example").Rewrite; len(got) != 0 {
		t.Errorf("lookup of a removed one = %q", got)
	}
}

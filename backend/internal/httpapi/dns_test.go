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
)

// dnsJSON is a good body for PUT dns.
const dnsJSON = `{"rateLimit":50,"rateLimitExempt":["192.168.1.7","10.1.2.3/8","fd00::1"],"cacheSize":500,
	"cacheMinTtl":60,"cacheMaxTtl":3600,"cacheOptimistic":false,"keepQueriesDays":7,"keepHistoryDays":30}`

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
	want("dns", `{"rateLimit":20,"rateLimitExempt":[],"cacheSize":10000,"cacheMinTtl":0,"cacheMaxTtl":86400,
		"cacheOptimistic":true,"keepQueriesDays":30,"keepHistoryDays":90,"queryRows":0}`)

	for range 5 {
		f.query(time.Minute, nil, "a.example", "allowed", "", nil)
	}
	f.exec(`DELETE FROM query WHERE id <= 2`) // pruned
	const stored = `{"rateLimit":50,"rateLimitExempt":["192.168.1.7","10.0.0.0/8","fd00::1"],"cacheSize":500,
		"cacheMinTtl":60,"cacheMaxTtl":3600,"cacheOptimistic":false,"keepQueriesDays":7,"keepHistoryDays":30,"queryRows":3}`
	answer := f.call("PUT", "dns", dnsJSON, 200).Body.String()
	want("dns", stored)
	want("dns", answer)
	if len(f.conf) != 1 || !reflect.DeepEqual(f.conf[0], dnsconf.Settings{
		RateLimit: 50, CacheSize: 500, CacheMinTTL: time.Minute, CacheMaxTTL: time.Hour,
		RateLimitExempt: []netip.Prefix{
			netip.MustParsePrefix("192.168.1.7/32"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::1/128"),
		},
		KeepQueries: 7 * day, KeepHistory: 30 * day,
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
		"keepHistoryDays",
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

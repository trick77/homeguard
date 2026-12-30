package httpapi

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/stats"
	"github.com/trick77/homeguard/internal/store"
)

// count adds a counter in the hour that began ago before the current one.
func (f *fixture) count(ago int, kind, key string, n int) {
	f.t.Helper()
	f.exec(`INSERT INTO stat_hour (hour, kind, key, count) VALUES (?, ?, ?, ?)`,
		t0.Truncate(time.Hour).Add(-time.Duration(ago)*time.Hour).UnixMilli(), kind, key, n)
}

func TestStatistics_ranges(t *testing.T) {
	f := signedIn(t)
	for _, ago := range []int{-1, 0, 23, 24, 167, 168, 719, 720} { // the last hour of a range and the first beyond it
		f.count(ago, store.StatTimeCache, "1", 1)
	}
	for _, tc := range []struct {
		params, step string
		hours        int
		answers      int64
	}{
		{"", "hour", 24, 2}, {"?range=24h", "hour", 24, 2}, {"?range=7d", "day", 168, 4}, {"?range=30d", "day", 720, 6},
	} {
		b := get[statisticsBody](f, "statistics"+tc.params)
		if b.Step != tc.step || len(b.Buckets) != tc.hours || b.Cache.FromCache != tc.answers {
			t.Errorf("%q: step %s, %d buckets, %d answers, want %+v", tc.params, b.Step, len(b.Buckets), b.Cache.FromCache, tc)
			continue
		}
		last := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
		first := last.Add(-time.Duration(tc.hours-1) * time.Hour)
		if !b.Buckets[0].Start.Equal(first) || !b.Buckets[tc.hours-1].Start.Equal(last) {
			t.Errorf("%q: %v to %v, want %v to %v", tc.params, b.Buckets[0].Start, b.Buckets[tc.hours-1].Start, first, last)
		}
		if b.Since.Answers == nil || !b.Since.Answers.Equal(first) {
			t.Errorf("%q: since %v, want %v", tc.params, b.Since.Answers, first)
		}
	}
	for _, r := range []string{"", "1h", "24H", "365d"} {
		f.call("GET", "statistics?range="+r, "", 400)
	}
}

func TestStatistics_empty(t *testing.T) {
	f := signedIn(t)
	b := get[map[string]json.RawMessage](f, "statistics")
	for key, want := range map[string]string{
		"step": `"hour"`, "startedAt": `"2026-03-01T11:30:00Z"`,
		"since":        `{"answers":null,"names":null,"upstreams":null}`,
		"cache":        `{"entries":0,"size":0,"evicted":0,"servedStale":0,"refreshed":0,"fromCache":0,"fromUpstream":0}`,
		"responseTime": `{"cache":{"medianMs":null,"p95Ms":null},"upstream":{"medianMs":null,"p95Ms":null}}`,
		"types":        `[]`, "codes": `[]`, "topNames": `[]`, "hiddenNames": `[]`, "lists": `[]`,
		"rateLimit": `{"dropped":0,"top":null}`,
		"upstreams": `[{"address":"https://192.0.2.1","encrypted":true,"queries":0,"failed":0,"medianMs":null},` +
			`{"address":"192.0.2.2:53","encrypted":false,"queries":0,"failed":0,"medianMs":null}]`,
	} {
		if string(b[key]) != want {
			t.Errorf("%s = %s, want %s", key, b[key], want)
		}
	}
	buckets := parseRaw[[]json.RawMessage](f, b["buckets"])
	want := `{"start":"2026-02-28T13:00:00Z","fromCache":0,"fromUpstream":0,"upstreamClassMs":null,"limited":0}`
	if len(buckets) != 24 || string(buckets[0]) != want {
		t.Errorf("%d buckets, the first %s, want %s", len(buckets), buckets[0], want)
	}
	if len(b) != 13 {
		t.Errorf("%d fields, want 13", len(b))
	}
}

func TestStatistics_hiddenNames(t *testing.T) {
	f := signedIn(t)
	f.count(1, store.StatName, "www.noise.example", 9)
	f.count(1, store.StatName, "a.example", 5)
	check := func(hidden []string, top ...nameCount) {
		t.Helper()
		b := get[statisticsBody](f, "statistics")
		if !reflect.DeepEqual(b.HiddenNames, hidden) || !reflect.DeepEqual(b.TopNames, top) {
			t.Errorf("hidden %q, top %v; want %q, %v", b.HiddenNames, b.TopNames, hidden, top)
		}
	}
	check([]string{}, nameCount{"www.noise.example", 9}, nameCount{"a.example", 5})
	f.call("PUT", "statistics/hidden/Noise.example", "", 204)
	check([]string{"noise.example"}, nameCount{"a.example", 5})
	f.call("PUT", "statistics/hidden/0%2F25.lan", "", 204)
	f.call("DELETE", "statistics/hidden/0%2F25.lan", "", 204)
	f.call("PUT", "statistics/hidden/a%20b", "", 400)
	f.call("DELETE", "statistics/hidden/a.example", "", 404)
	f.call("DELETE", "statistics/hidden/noise.example", "", 204)
	check([]string{}, nameCount{"www.noise.example", 9}, nameCount{"a.example", 5})
}

func parseRaw[T any](f *fixture, raw json.RawMessage) T {
	f.t.Helper()
	var v T
	f.ok(json.Unmarshal(raw, &v))
	return v
}

func TestStatistics(t *testing.T) {
	f := signedIn(t)
	own, err := f.lists.Add(t.Context(), lists.NewList{Content: "bad.example", Name: "Mine", Class: filter.Threat})
	f.ok(err)
	f.dns = dnsproxy.Stats{CacheEntries: 3, CacheSize: 10, Evicted: 4, ServedStale: 5, Refreshed: 6}
	for i, qtype := range []int{1, 28, 65, 16, 65280, 12, 33, 15} {
		f.count(1, store.StatQtype, fmt.Sprint(qtype), 100-i)
	}
	for i, code := range []int{0, 3, 2, 5, 3000, 1} { // no more than fit
		f.count(1, store.StatRcode, fmt.Sprint(code), 100-i)
	}
	for i := range 12 {
		f.count(2, store.StatName, fmt.Sprintf("n%02d.example", i), 100-i)
	}
	f.count(1, store.StatBlockedThreats, fmt.Sprint(own.ID), 30)
	off, err := f.lists.Add(t.Context(), lists.NewList{Content: "ads.example", Name: "Off", Class: filter.Ads})
	f.ok(err)
	f.ok(f.lists.SetEnabled(t.Context(), off.ID, false))
	f.count(1, store.StatBlockedAds, fmt.Sprint(off.ID), 4)
	f.count(1, store.StatBlockedAds, "999", 20) // removed
	f.count(1, store.StatBlockedThreats, "998", 3)
	f.count(1, store.StatBlockedAds, "0", 10)
	f.count(1, store.StatBlockedAds, fmt.Sprint(store.StatSafeSearchID), 9)
	f.count(1, store.StatTimeCache, "1", 7)
	f.count(1, store.StatTimeUpstream, "20", 8)
	const doh = "https://192.0.2.1"
	f.count(3, store.StatUpstreamQueries, doh, 9)
	f.count(3, store.StatUpstreamFailed, doh, 2)
	f.count(3, store.StatUpstreamTime, doh+"\t50", 7)
	f.count(3, store.StatUpstreamQueries, "192.0.2.99:53", 9) // no longer configured
	f.count(1, store.StatLimited, "192.0.2.7", 5)
	f.count(1, store.StatLimited, "", 6)
	f.exec(`DROP TABLE query`) // tens of millions of rows: never read for this

	b := get[statisticsBody](f, "statistics")
	ms := func(n int64) *int64 { return &n }
	hour := func(ago int) *time.Time {
		h := t0.Truncate(time.Hour).Add(-time.Duration(ago) * time.Hour)
		return &h
	}
	equal := func(what string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %+v, want %+v", what, got, want)
		}
	}
	equal("since", b.Since, sinceBody{Answers: hour(1), Names: hour(2), Upstreams: hour(3)})
	equal("cache", b.Cache, cacheStatsBody{
		Entries: 3, Size: 10, Evicted: 4, ServedStale: 5, Refreshed: 6, FromCache: 7, FromUpstream: 8,
	})
	equal("bucket", b.Buckets[22], bucketBody{
		Start: *hour(1), FromCache: 7, FromUpstream: 8, UpstreamClassMs: ms(20), Limited: 11,
	})
	equal("response time", b.ResponseTime, responseTimeBody{
		Cache: timesBody{MedianMs: ms(1), P95Ms: ms(1)}, Upstream: timesBody{MedianMs: ms(20), P95Ms: ms(20)},
	})
	equal("types", b.Types, []typeCount{
		{"A", 100}, {"AAAA", 99}, {"HTTPS", 98}, {"TXT", 97}, {"TYPE65280", 96}, {"PTR", 95}, {"other", 94 + 93},
	})
	equal("codes", b.Codes, []codeCount{
		{"NOERROR", 100}, {"NXDOMAIN", 99}, {"SERVFAIL", 98}, {"REFUSED", 97}, {"RCODE3000", 96}, {"FORMERR", 95},
	})
	if len(b.TopNames) != 10 || b.TopNames[0] != (nameCount{"n00.example", 100}) {
		t.Errorf("top names = %+v", b.TopNames)
	}
	equal("lists", b.Lists, []listCount{
		{own.ID, "Mine", filter.Threat, 30}, {0, "", filter.Ads, 10}, {-1, "", filter.Ads, 9},
		{unusedLists, "", filter.Threat, 3}, {unusedLists, "", filter.Ads, 20 + 4},
	})
	equal("upstreams", b.Upstreams, []upstreamStatsBody{
		{upstreamBody: upstreamBody{doh, true}, Queries: 9, Failed: 2, MedianMs: ms(50)},
		{upstreamBody: upstreamBody{"192.0.2.2:53", false}},
	})
	equal("rate limit", b.RateLimit, rateLimitBody{Dropped: 11, Top: &clientCount{"192.0.2.7", 5}})
}

// Two accounts at one provider differ only in the path, which is not shown.
func TestUpstreamStats_shownAlike(t *testing.T) {
	var ups []dnsconf.Upstream
	for _, s := range []string{
		"192.0.2.2", "https://192.0.2.1/one/dns-query", "https://192.0.2.1/two/dns-query", "tls://192.0.2.3",
	} {
		u, err := dnsproxy.ParseUpstream(s)
		if err != nil {
			t.Fatal(err)
		}
		ups = append(ups, dnsconf.Upstream{Upstream: u})
	}
	got := upstreamStats(ups, []stats.UpstreamCount{{Address: ups[1].String(), Queries: 5, Failed: 1}})
	want := []upstreamStatsBody{
		{upstreamBody: upstreamBody{ups[0].String(), false}},
		{upstreamBody: upstreamBody{ups[1].String(), true}, Queries: 5, Failed: 1},
		{upstreamBody: upstreamBody{ups[3].String(), true}},
	}
	if !slices.Equal(got, want) {
		t.Errorf("upstreams = %+v, want %+v", got, want)
	}
}

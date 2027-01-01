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
		params        string
		step, buckets int
		hours         int
		answers       int64
	}{
		// 24 hours end with the running step, at half past.
		{"", 10, 23*6 + 4, 24, 2}, {"?range=24h", 10, 23*6 + 4, 24, 2}, {"?range=7d", 60, 168, 168, 4},
		{"?range=30d", 60, 720, 720, 6},
	} {
		b := get[statisticsBody](f, "statistics"+tc.params)
		if b.StepMinutes != tc.step || len(b.Buckets) != tc.buckets || b.Cache.FromCache != tc.answers {
			t.Errorf("%q: step %d, %d buckets, %d answers, want %+v", tc.params, b.StepMinutes, len(b.Buckets),
				b.Cache.FromCache, tc)
			continue
		}
		first := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC).Add(-time.Duration(tc.hours-1) * time.Hour)
		answers := int64(0)
		for i, bucket := range b.Buckets {
			if want := first.Add(time.Duration(i*tc.step) * time.Minute); !bucket.Start.Equal(want) {
				t.Errorf("%q: bucket %d starts at %v, want %v", tc.params, i, bucket.Start, want)
			}
			answers += bucket.FromCache
		}
		if answers != tc.answers {
			t.Errorf("%q: %d answers in the buckets, want %d", tc.params, answers, tc.answers)
		}
		if b.Since.Answers == nil || !b.Since.Answers.Equal(first) {
			t.Errorf("%q: since %v, want %v", tc.params, b.Since.Answers, first)
		}
	}
	for _, r := range []string{"", "1h", "24H", "365d"} {
		f.call("GET", "statistics?range="+r, "", 400)
	}
}

func TestStatistics_usage(t *testing.T) {
	f := signedIn(t)
	f.household()
	for _, ago := range []int{23, 167, 719, 720} {
		f.exec(`INSERT INTO query_hour (hour, result, cached, count) VALUES (?1, 'allowed', 0, 60), (?1, 'allowed', 1, 6),
			(?1, 'blocked', 0, 12), (?1, 'threat_blocked', 0, 6)`,
			t0.Truncate(time.Hour).Add(-time.Duration(ago)*time.Hour).UnixMilli())
		f.query(t0.Sub(t0.Truncate(time.Hour))+time.Duration(ago)*time.Hour, 1, "ads.example", "blocked", "x", 1)
	}
	// The two shorter ones first and again: each range keeps lists of its own.
	for _, tc := range []struct {
		params      string
		ranks, span int
	}{{"?range=24h", 1, 24}, {"?range=7d", 2, 168}, {"?range=30d", 3, 720}, {"?range=24h", 1, 24}, {"?range=7d", 2, 168}} {
		b := get[statisticsBody](f, "statistics"+tc.params)
		var allowed, blocked, threats int64
		for _, bucket := range b.Buckets {
			allowed, blocked, threats = allowed+bucket.Allowed, blocked+bucket.Blocked, threats+bucket.ThreatBlocked
		}
		n := int64(tc.ranks)
		if allowed != 66*n || blocked != 12*n || threats != 6*n {
			t.Errorf("%s: %d allowed, %d blocked, %d threats, want %d hours of 66, 12 and 6",
				tc.params, allowed, blocked, threats, n)
		}
		if want := []topDevice{{1, "laptop", "192.168.1.10", n, n}}; !slices.Equal(b.TopDevices, want) {
			t.Errorf("%s: top devices = %+v, want %+v", tc.params, b.TopDevices, want)
		}
		if want := []topBlocked{{"ads.example", "nuisance", n}}; !slices.Equal(b.TopBlocked, want) {
			t.Errorf("%s: top blocked = %+v, want %+v", tc.params, b.TopBlocked, want)
		}
		first := t0.Truncate(time.Hour).Add(-time.Duration(tc.span-1) * time.Hour)
		if b.Since.Tops == nil || !b.Since.Tops.Equal(first) {
			t.Errorf("%s: top lists since %v, want %v", tc.params, b.Since.Tops, first)
		}
	}
}

func TestStatistics_steps(t *testing.T) {
	f := signedIn(t)
	slot := func(at time.Time, kind, key string, n int) {
		f.exec(`INSERT INTO stat_slot (slot, kind, key, count) VALUES (?, ?, ?, ?)`, at.UnixMilli(), kind, key, n)
	}
	slot(t0.Add(-40*time.Hour), store.SlotAllowed, "", 1) // so no hour is spread any more
	slot(t0, store.SlotTimeUpstream, "100", 2)
	slot(t0, store.SlotTimeUpstream, "20", 5)
	slot(t0, store.SlotTimeCache, "1", 3)
	slot(t0, store.SlotLimited, "", 4)
	f.count(0, store.StatTimeUpstream, "100", 9)
	ms := int64(20)
	want := bucketBody{
		Start: t0, FromCache: 3, FromUpstream: 7, UpstreamClassMs: &ms, UpstreamClasses: []classCount{{20, 5}, {100, 2}},
		Limited: 4,
	}
	b := get[statisticsBody](f, "statistics")
	if got := b.Buckets[len(b.Buckets)-1]; !reflect.DeepEqual(got, want) {
		t.Errorf("last bucket = %+v, want %+v", got, want)
	}
	if b.Cache.FromUpstream != 9 {
		t.Errorf("%d answers from upstream in total, want the hourly 9", b.Cache.FromUpstream)
	}
}

func TestStatistics_empty(t *testing.T) {
	f := signedIn(t)
	b := get[map[string]json.RawMessage](f, "statistics")
	for key, want := range map[string]string{
		"stepMinutes": `10`, "startedAt": `"2026-03-01T11:30:00Z"`,
		"since":        `{"answers":null,"names":null,"upstreams":null,"tops":null}`,
		"cache":        `{"entries":0,"size":0,"evicted":0,"servedStale":0,"refreshed":0,"fromCache":0,"fromUpstream":0,"fromRoutes":0}`,
		"responseTime": `{"cache":{"medianMs":null,"p95Ms":null},"upstream":{"medianMs":null,"p95Ms":null}}`,
		"types":        `[]`, "codes": `[]`, "topNames": `[]`, "hiddenNames": `[]`, "lists": `[]`,
		"topDevices": `[]`, "topBlocked": `[]`,
		"rateLimit": `{"dropped":0,"top":null}`,
		"upstreams": `[{"address":"https://192.0.2.1","encrypted":true,"queries":0,"failed":0,"medianMs":null},` +
			`{"address":"192.0.2.2:53","encrypted":false,"queries":0,"failed":0,"medianMs":null}]`,
	} {
		if string(b[key]) != want {
			t.Errorf("%s = %s, want %s", key, b[key], want)
		}
	}
	buckets := parseRaw[[]json.RawMessage](f, b["buckets"])
	want := `{"start":"2026-02-28T13:00:00Z","allowed":0,"blocked":0,"threatBlocked":0,"fromCache":0,"fromUpstream":0,"upstreamClassMs":null,` +
		`"upstreamClasses":[],"limited":0}`
	if len(buckets) != 23*6+4 || string(buckets[0]) != want {
		t.Errorf("%d buckets, the first %s, want %s", len(buckets), buckets[0], want)
	}
	if len(b) != 15 {
		t.Errorf("%d fields, want 15", len(b))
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
	off, err := f.lists.Add(t.Context(), lists.NewList{Content: "ads.example", Name: "Off", Class: filter.Nuisance})
	f.ok(err)
	f.ok(f.lists.SetEnabled(t.Context(), off.ID, false))
	f.count(1, store.StatBlocked, fmt.Sprint(off.ID), 4)
	f.count(1, store.StatBlocked, "999", 20) // removed
	f.count(1, store.StatBlockedThreats, "998", 3)
	f.count(1, store.StatBlocked, "0", 10)
	f.count(1, store.StatBlocked, fmt.Sprint(store.StatSafeSearchID), 9)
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
	week := get[statisticsBody](f, "statistics?range=7d")
	equal("bucket", week.Buckets[166], bucketBody{
		Start: *hour(1), FromCache: 7, FromUpstream: 8, UpstreamClassMs: ms(20), UpstreamClasses: []classCount{{20, 8}},
		Limited: 11,
	})
	equal("first bucket of that hour", b.Buckets[22*6], bucketBody{ // only the hour was counted: a sixth, and of the rest
		Start: *hour(1), FromCache: 2, FromUpstream: 2, UpstreamClassMs: ms(20), UpstreamClasses: []classCount{{20, 2}},
		Limited: 2,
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
		{own.ID, "Mine", filter.Threat, 30}, {0, "", filter.Nuisance, 10}, {-1, "", filter.Nuisance, 9},
		{unusedLists, "", filter.Threat, 3}, {unusedLists, "", filter.Nuisance, 20 + 4},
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
	// A route's own resolver is a row of its own, even one that is also a usual upstream.
	routes := []lists.Route{{ID: 4, Name: "R", Upstreams: []lists.RouteUpstream{{ID: 1, Upstream: ups[1].Upstream}}}}
	got := upstreamStats(ups, routes, []stats.UpstreamCount{
		{Address: ups[1].String(), Queries: 5, Failed: 1}, {Route: 4, Address: ups[1].String(), Queries: 2, Median: 50},
		{Route: 3, Address: ups[1].String(), Queries: 9}, // of a route that is gone
	})
	want := []upstreamStatsBody{
		{upstreamBody: upstreamBody{ups[0].String(), false}},
		{upstreamBody: upstreamBody{ups[1].String(), true}, Queries: 5, Failed: 1},
		{upstreamBody: upstreamBody{ups[3].String(), true}},
		{upstreamBody: upstreamBody{ups[1].String(), true}, Route: "R", Queries: 2, MedianMs: got[len(got)-1].MedianMs},
	}
	if ms := want[3].MedianMs; ms == nil || *ms != 50 {
		t.Errorf("median of the route = %v, want 50", ms)
	}
	if !slices.Equal(got, want) {
		t.Errorf("upstreams = %+v, want %+v", got, want)
	}
}

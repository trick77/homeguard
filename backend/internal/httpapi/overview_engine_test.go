package httpapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/dnsproxy"
)

// queryHour counts n queries in the hour that lies hours before the running one.
func (f *fixture) queryHour(hours int, n int64) {
	f.t.Helper()
	f.exec(`INSERT INTO query_hour (hour, result, cached, count) VALUES (?, 'allowed', 0, ?)
		ON CONFLICT DO UPDATE SET count = count + excluded.count`,
		t0.Truncate(time.Hour).Add(-time.Duration(hours)*time.Hour).UnixMilli(), n)
}

// The UI reads every one of these names; a series without a value is [], not null.
func TestOverview_engineEmpty(t *testing.T) {
	f := signedIn(t)
	b := get[struct {
		Engine map[string]json.RawMessage
		Marks  json.RawMessage
	}](f, "overview")
	hours := "[" + strings.TrimSuffix(strings.Repeat("null,", 24), ",") + "]"
	want := map[string]string{
		"perMinute": "[]", "cacheEntries": "0", "cacheSize": "0", "cacheBytes": "0", "cacheHistory": "[]",
		"upstreamMedianMs": "null", "upstreamP95Ms": "null", "upstreamHours": hours,
		"logQueries": "0", "logSince": "null", "logDays": "[]",
	}
	for name, v := range want {
		if got := string(b.Engine[name]); got != v {
			t.Errorf("%s = %s, want %s", name, got, v)
		}
	}
	if len(b.Engine) != len(want)+1 || len(b.Engine["databaseBytes"]) < len("4096") {
		t.Errorf("engine = %s", b.Engine)
	}
	if string(b.Marks) != "[]" {
		t.Errorf("marks = %s", b.Marks)
	}
}

func TestOverview_engine(t *testing.T) {
	f := signedIn(t)
	f.dns = dnsproxy.Stats{CacheEntries: 7, CacheSize: 100}
	f.activity = dnsproxy.Activity{PerMinute: []uint64{3, 0, 5}, CacheBytes: 4200, CacheHistory: []int64{0, 4100}}
	f.query(time.Minute, nil, "a.example", "allowed", "", nil)
	f.query(49*time.Hour, nil, "a.example", "allowed", "", nil)
	f.queryHour(0, 10)
	f.queryHour(23, 1)
	f.queryHour(48, 5)  // the day between has none
	f.queryHour(49, 2)  // the oldest query's
	f.queryHour(80, 90) // its queries are deleted
	hour := t0.Truncate(time.Hour).UnixMilli()
	f.exec(`INSERT INTO stat_hour (hour, kind, key, count) VALUES (?1, 'time_upstream', '20', 9),
		(?1, 'time_upstream', '200', 1), (?2, 'time_upstream', '50', 1)`, hour, hour-(23*time.Hour).Milliseconds())

	e := get[overviewBody](f, "overview").Engine
	if !slices.Equal(e.PerMinute, []uint64{3, 0, 5}) || e.CacheEntries != 7 || e.CacheSize != 100 || e.CacheBytes != 4200 ||
		!slices.Equal(e.CacheHistory, []int64{0, 4100}) {
		t.Errorf("live figures = %+v", e)
	}
	if e.UpstreamMedianMs == nil || *e.UpstreamMedianMs != 20 || e.UpstreamP95Ms == nil || *e.UpstreamP95Ms != 200 {
		t.Errorf("upstream times = %v, %v", e.UpstreamMedianMs, e.UpstreamP95Ms)
	}
	if h := e.UpstreamHours; len(h) != 24 || h[0] == nil || *h[0] != 50 || h[1] != nil || h[23] == nil || *h[23] != 20 {
		t.Errorf("upstream hours = %v", h)
	}
	if e.LogQueries != 18 || e.LogSince == nil || !e.LogSince.Equal(t0.Add(-49*time.Hour)) {
		t.Errorf("log = %d since %v", e.LogQueries, e.LogSince)
	}
	if !slices.Equal(e.LogDays, []int64{90, 7, 0, 11}) {
		t.Errorf("log days = %v", e.LogDays)
	}
}

func TestOverview_logDaysEndAfterThirty(t *testing.T) {
	f := signedIn(t)
	f.queryHour(30*24, 100)
	f.queryHour(30*24-1, 7)
	if d := get[overviewBody](f, "overview").Engine.LogDays; len(d) != 30 || d[0] != 7 || d[29] != 0 {
		t.Errorf("log days = %v", d)
	}
}

// The database is read once a minute, the proxy's own figures are live.
func TestOverview_keepsTheStoredFiguresAMinute(t *testing.T) {
	f := signedIn(t)
	want := func(queries int64) {
		t.Helper()
		if got := get[overviewBody](f, "overview").Engine.LogQueries; got != queries {
			t.Errorf("%d queries in the log, want %d", got, queries)
		}
	}
	add := func() {
		f.query(0, nil, "a.example", "allowed", "", nil)
		f.queryHour(0, 1)
	}
	want(0)
	add()
	want(1) // nothing kept of the empty start
	add()
	f.now = t0.Add(topsFor - time.Millisecond)
	want(1)
	f.dns.CacheEntries = 3
	if e := get[overviewBody](f, "overview").Engine; e.CacheEntries != 3 {
		t.Errorf("%d cache entries, want the live 3", e.CacheEntries)
	}
	f.now = t0.Add(topsFor)
	want(2)
	add()
	f.now = t0.Add(-time.Hour) // set back
	want(3)
}

func TestOverview_databaseBytesWithoutFreePages(t *testing.T) {
	f := signedIn(t)
	size := func() int64 { return get[overviewBody](f, "overview").Engine.DatabaseBytes }
	f.exec(`INSERT INTO setting (key, value) VALUES ('filler', hex(zeroblob(500000)))`)
	full := size()
	f.exec(`DELETE FROM setting WHERE key = 'filler'`)
	if after := size(); after <= 0 || after > full-900_000 {
		t.Errorf("%d bytes, %d after a megabyte went", full, after)
	}
}

func TestOverview_marks(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	marks := func() []markBody { return get[overviewBody](f, "overview").Marks }
	first := t0.Truncate(time.Hour).Add(-23 * time.Hour)
	reason := func(kind, subject, detail string) string { return behaviour.Reason(kind, subject, detail) }
	want := []markBody{
		{t0.Add(-2 * time.Hour), "threat", 1, "laptop", "192.168.1.10", "old.example", true}, // resolved
		{t0.Add(-10 * time.Minute), "behaviour", 2, "", "192.168.1.20", "Shows several unusual signals", false},
		{t0.Add(-10 * time.Minute), "signal", 2, "", "192.168.1.20",
			reason("lookup_data", "tunnel.example", `{"count":30}`), false},
		{t0.Add(-10 * time.Minute), "signal", 1, "laptop", "192.168.1.10", reason("nx_burst", "", `{"count":47}`), false},
		{t0.Add(-2 * time.Minute), "signal", 1, "laptop", "192.168.1.10",
			reason("new_destination", "fresh.example", `{}`), false},
		{t0.Add(-time.Minute), "threat", 1, "laptop", "192.168.1.10", "bad.example", true},
	}
	if got := marks(); !slices.Equal(got, want) {
		t.Errorf("marks = %+v, want %+v", got, want)
	}

	for _, change := range []string{
		`UPDATE signal SET damped = 1 WHERE id = 2`, `UPDATE signal SET damped = 0, counted_at = NULL WHERE id = 2`,
		`UPDATE signal SET counted_at = 1, state = 'dismissed' WHERE id = 2`,
		`UPDATE signal SET state = 'normal' WHERE id = 2`,
	} {
		f.exec(change)
		if got := marks(); len(got) != len(want)-1 || slices.Contains(got, want[3]) {
			t.Errorf("after %s: %+v", change, got)
		}
	}
	f.exec(`UPDATE signal SET state = 'expired' WHERE id = 2`)
	if got := marks(); !slices.Equal(got, want) {
		t.Errorf("with an expired one: %+v", got)
	}

	// The chart's first hour is in, what came before it is not.
	f.exec(`UPDATE incident SET last_seen = ? WHERE id = 1`, first.UnixMilli())
	f.exec(`UPDATE incident SET last_seen = ? WHERE id = 2`, first.UnixMilli()-1)
	f.exec(`UPDATE signal SET last_seen = ?`, first.UnixMilli()-1)
	if got := marks(); len(got) != 2 || got[0].Text != "bad.example" || !got[0].At.Equal(first) ||
		got[1].Kind != "behaviour" {
		t.Errorf("marks at the edge = %+v", got)
	}
}

// A look-back find is of when the device asked, not of when the list learned the name.
func TestOverview_lookbackFind(t *testing.T) {
	f := signedIn(t)
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (1, 'laptop', 1, 1)`)
	f.exec(`INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen, origin, asked_at)
		VALUES (1, 'bad.example', 'threat', 'open', 1, ?1, ?1, 'lookback', ?2)`, at(time.Minute), at(3*time.Hour))
	want := func(marks int, asked time.Duration, blocked bool) {
		t.Helper()
		b := get[overviewBody](f, "overview")
		if b.LastThreatAt == nil || !b.LastThreatAt.Equal(t0.Add(-asked)) {
			t.Errorf("last threat = %v, want %v ago", b.LastThreatAt, asked)
		}
		if len(b.Marks) != marks || marks > 0 && (!b.Marks[0].At.Equal(t0.Add(-asked)) || b.Marks[0].Blocked != blocked) {
			t.Errorf("marks = %+v", b.Marks)
		}
	}
	want(1, 3*time.Hour, false)
	f.exec(`UPDATE incident SET asked_at = ?`, at(12*24*time.Hour))
	want(0, 12*24*time.Hour, false)
	f.exec(`UPDATE incident SET count = 2`) // asked for again
	want(1, time.Minute, true)
	f.exec(`UPDATE incident SET passed_at = 1`)
	want(1, time.Minute, false)
}

func TestOverview_behaviourIsNoThreat(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	f.exec(`DELETE FROM incident WHERE kind = 'list'`)
	if b := get[overviewBody](f, "overview"); b.OpenBehaviourIncidentCount != 1 || b.LastThreatAt != nil {
		t.Errorf("%d behaviour incidents, last threat %v", b.OpenBehaviourIncidentCount, b.LastThreatAt)
	}
}

// The lists and the totals cover the same hours, also right after one began.
func TestOverview_topListsOfTheHoursShown(t *testing.T) {
	f := signedIn(t)
	f.household()
	hour := t0.Truncate(time.Hour)
	f.query(t0.Sub(hour)+23*time.Hour, 1, "in.example", "blocked", "x", 1)
	f.query(t0.Sub(hour)+23*time.Hour+time.Millisecond, 1, "before.example", "blocked", "x", 1)
	f.query(t0.Sub(hour)-2*time.Hour, 1, "clock-ahead.example", "blocked", "x", 1)
	names := func() (names []string) {
		for _, n := range get[overviewBody](f, "overview").TopBlocked {
			names = append(names, n.Name)
		}
		return names
	}
	f.now = hour.Add(time.Hour - time.Millisecond)
	if got := names(); !slices.Equal(got, []string{"in.example"}) {
		t.Errorf("top blocked = %v", got)
	}
	f.now = hour.Add(time.Hour)
	if got := names(); len(got) != 0 {
		t.Errorf("top blocked = %v, kept from the hours before", got)
	}
}

func TestOverview_onlyTheLatestMarks(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.exec(`DELETE FROM incident`)
	const numbers = `WITH RECURSIVE n (i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2) `
	f.exec(numbers+`INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen)
		SELECT 1, i || '.example', 'threat', 'open', 1, 1, ?1 + i FROM n`, at(time.Hour), overviewMarks)
	f.exec(numbers+`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, counted_at)
		SELECT 1, 'beacon', i || '.example', 'open', 1, ?1 + i, 1 FROM n`, at(time.Minute), overviewMarks)
	got := get[overviewBody](f, "overview").Marks
	if len(got) != 2*overviewMarks || got[0].Text != "1.example" || got[overviewMarks].Kind != "signal" ||
		!got[overviewMarks].At.Equal(t0.Add(-time.Minute+time.Millisecond)) {
		t.Errorf("%d marks: %+v", len(got), got)
	}
}

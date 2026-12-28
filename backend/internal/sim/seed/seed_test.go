package seed

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/device"
	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/querylog"
	"github.com/trick77/homeguard/internal/sim/world"
	"github.com/trick77/homeguard/internal/store"
)

func zurich(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Zurich")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// moments runs f at times of day that differ in how much of today there is, and around the clock changes.
func moments(t *testing.T, f func(t *testing.T, now time.Time)) {
	t.Helper()
	loc := zurich(t)
	for name, now := range map[string]time.Time{
		"afternoon":           time.Date(2026, 6, 17, 15, 24, 10, 123456789, loc),
		"midnight":            time.Date(2026, 6, 17, 0, 0, 0, 0, loc),
		"just after midnight": time.Date(2026, 6, 17, 0, 3, 0, 0, loc),
		"spring":              time.Date(2026, 4, 2, 9, 0, 0, 0, loc),
		"first day too long":  time.Date(2026, 10, 31, 23, 50, 0, 0, loc), // it began over 7 * 24 h ago
	} {
		t.Run(name, func(t *testing.T) { f(t, now) })
	}
}

func newWorld(t *testing.T) *world.World {
	t.Helper()
	w, err := world.New(1, 10)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func open(t *testing.T, path string) *sql.DB {
	t.Helper()
	st, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st.DB
}

// seeded returns a new database seeded with w.
func seeded(t *testing.T, w *world.World, now time.Time) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), store.FileName)
	if err := Write(t.Context(), path, w, now); err != nil {
		t.Fatal(err)
	}
	return open(t, path)
}

func count(t *testing.T, db *sql.DB, query string, args ...any) (n int64) {
	t.Helper()
	if err := db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// dump returns every row of a query as text.
func dump(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), query)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		values, into := make([]any, len(cols)), make([]any, len(cols))
		for i := range values {
			into[i] = &values[i]
		}
		if err := rows.Scan(into...); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%v", values))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// perDay returns how many of a device's rows each local day has, by a query for unix ms.
func perDay(t *testing.T, db *sql.DB, loc *time.Location, query string, id int) map[string]int {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), query, id)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer func() { _ = rows.Close() }()
	days := map[string]int{}
	for rows.Next() {
		var ts int64
		if err := rows.Scan(&ts); err != nil {
			t.Fatal(err)
		}
		days[time.UnixMilli(ts).In(loc).Format(time.DateOnly)]++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return days
}

func TestWrite(t *testing.T) {
	moments(t, func(t *testing.T, now time.Time) {
		w := newWorld(t)
		db, again := seeded(t, w, now), seeded(t, newWorld(t), now)
		for _, query := range []string{
			`SELECT * FROM device ORDER BY id`,
			`SELECT * FROM device_addr ORDER BY ip`,
			`SELECT * FROM query ORDER BY id`,
			`SELECT * FROM query_hour ORDER BY hour, result, cached`,
			`SELECT * FROM stat_hour ORDER BY hour, kind, key`,
		} {
			got := dump(t, db, query)
			if len(got) == 0 || !slices.Equal(got, dump(t, again, query)) {
				t.Errorf("%s: %d rows, want some and the same ones twice", query, len(got))
			}
		}

		queries := count(t, db, `SELECT count(*) FROM query`)
		if n := count(t, db, `SELECT sum(count) FROM query_hour`); n != queries {
			t.Errorf("query_hour counts %d queries, want %d", n, queries)
		}
		const perKind = `SELECT coalesce(sum(count), 0) FROM stat_hour WHERE kind = ?`
		cached := count(t, db, `SELECT count(*) FROM query WHERE cached = 1`)
		for kind, want := range map[string]int64{
			store.StatQtype: queries, store.StatRcode: queries, store.StatName: queries,
			store.StatTimeCache: cached, store.StatTimeUpstream: queries - cached,
		} {
			if n := count(t, db, perKind, kind); n != want {
				t.Errorf("stat_hour counts %d queries as %s, want %d", n, kind, want)
			}
		}
		for kind, column := range map[string]string{store.StatQtype: "qtype", store.StatName: "name"} {
			got := dump(t, db, `SELECT hour, key, count FROM stat_hour WHERE kind = '`+kind+`' ORDER BY 1, 2`)
			want := dump(t, db, `SELECT ts - ts % 3600000, CAST(`+column+` AS TEXT), count(*) FROM query
				GROUP BY 1, 2 ORDER BY 1, 2`)
			if !slices.Equal(got, want) {
				t.Errorf("stat_hour does not match the queries by hour and %s", column)
			}
		}
		if n := count(t, db, `SELECT max(ts) FROM query`); n > now.UnixMilli() {
			t.Errorf("last query at %d, after now %d", n, now.UnixMilli())
		}
		first := time.Date(now.Year(), now.Month(), now.Day()-pastDays, 0, 0, 0, 0, now.Location())
		if n := count(t, db, `SELECT min(ts) FROM query`); n < first.UnixMilli() || n < now.Add(-retention).UnixMilli() {
			t.Errorf("first query at %v, before the first day or older than the log keeps", time.UnixMilli(n))
		}
		if n := count(t, db, `SELECT count(*) FROM query a JOIN query b ON b.id = a.id + 1 WHERE b.ts < a.ts`); n != 0 {
			t.Errorf("%d queries have a lower id than an earlier one", n)
		}
		if n := count(t, db, `SELECT count(*) FROM device d WHERE (first_seen, last_seen, queries) IS NOT
			(SELECT min(ts), max(ts), count(*) FROM query WHERE device_id = d.id)`); n != 0 {
			t.Errorf("%d devices do not match their queries", n)
		}
		for i, d := range w.All() {
			days := perDay(t, db, now.Location(), `SELECT ts FROM query WHERE device_id = ? AND rcode = 0`, deviceID(i))
			if len(days) != pastDays+1 {
				t.Errorf("%s has queries on %d days, want %d: %v", d.Name, len(days), pastDays+1, days)
			}
			least, most := 60, 120
			if d.Quiet {
				least, most = 10, 20
			}
			for day, n := range days {
				if day != now.Format(time.DateOnly) && (n < least || n > most) {
					t.Errorf("%s has %d queries on %s, want %d to %d", d.Name, n, day, least, most)
				}
			}
		}
	})
}

func TestWrite_usedDatabase(t *testing.T) {
	now := time.Date(2026, 6, 17, 15, 24, 0, 0, zurich(t))
	for name, stmt := range map[string]string{
		"backfilled": `INSERT INTO setting (key, value) VALUES ('behaviour_backfilled', '1')`,
		"device":     `INSERT INTO device (name, first_seen, last_seen) VALUES ('old', 1, 1)`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), store.FileName)
			db := open(t, path)
			if _, err := db.ExecContext(t.Context(), stmt); err != nil {
				t.Fatal(err)
			}
			state := func() []string {
				return slices.Concat(dump(t, db, `SELECT * FROM device`), dump(t, db, `SELECT * FROM device_addr`),
					dump(t, db, `SELECT * FROM query`), dump(t, db, `SELECT * FROM query_hour`),
					dump(t, db, `SELECT * FROM setting ORDER BY key`))
			}
			before := state()
			if err := Write(t.Context(), path, newWorld(t), now); err == nil {
				t.Error("no error for a database in use")
			}
			if after := state(); !slices.Equal(after, before) {
				t.Errorf("the database changed from %v to %v", before, after)
			}
		})
	}
}

// backfill runs the real engine on db until it has read the query log.
func backfill(t *testing.T, db *sql.DB, now time.Time) {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	e := behaviour.New(behaviour.Options{
		DB: db, Log: log, Device: device.New(device.Options{DB: db, Log: log}).Resolve,
		OpenIncident: func(context.Context, *sql.Tx, int64, string, string, time.Time) (int64, bool, error) {
			return 0, false, nil
		},
		Digest:   func(context.Context, *sql.Tx, string, string) (int, error) { return 0, nil },
		Location: now.Location(),
		Now:      func() time.Time { return now },
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); e.Run(ctx) }()
	defer func() { cancel(); waittest.Done(t, "the engine to stop", done) }()
	waittest.For(t, "the backfill", func() bool {
		return count(t, db, `SELECT count(*) FROM setting WHERE key = ?`, keyBackfilled) == 1
	})
}

func TestWrite_backfill(t *testing.T) {
	moments(t, func(t *testing.T, now time.Time) {
		w := newWorld(t)
		db := seeded(t, w, now)
		backfill(t, db, now)

		if n := count(t, db, `SELECT count(*) FROM device WHERE learned_at IS NOT NULL`); n != int64(len(w.All())) {
			t.Errorf("%d devices learned, want %d", n, len(w.All()))
		}
		if rows := dump(t, db, `SELECT * FROM normal`); len(rows) != 0 {
			t.Errorf("habits filed: %v", rows)
		}
		if rows := dump(t, db, `SELECT * FROM signal`); len(rows) != 0 {
			t.Errorf("signals raised: %v", rows)
		}
		limit := behaviour.For(behaviour.Normal).QuietPerDay
		for i, d := range w.All() {
			fresh := perDay(t, db, now.Location(), `SELECT first_seen FROM device_domain WHERE device_id = ?`, deviceID(i))
			most, total := 0, 0
			for _, n := range fresh {
				most, total = max(most, n), total+n
			}
			if total != len(d.Domains()) {
				t.Errorf("%s knows %d domains, want %d", d.Name, total, len(d.Domains()))
			}
			if quiet := most <= limit; quiet != d.Quiet {
				t.Errorf("%s: quiet = %v, want %v; new domains per day: %v", d.Name, quiet, d.Quiet, fresh)
			}
			if n := fresh[now.Format(time.DateOnly)]; n != 0 {
				t.Errorf("%s has %d new domains today, want none", d.Name, n)
			}
		}
	})
}

func TestWrite_livePath(t *testing.T) {
	now := time.Date(2026, 6, 17, 15, 24, 0, 0, zurich(t))
	w := newWorld(t)
	db := seeded(t, w, now)
	log := slog.New(slog.DiscardHandler)
	devices := device.New(device.Options{DB: db, Log: log})
	wantDevices := func() {
		t.Helper()
		if n := count(t, db, `SELECT count(*) FROM device`); n != int64(len(w.All())) {
			t.Errorf("%d devices, want the %d seeded ones", n, len(w.All()))
		}
	}
	for i, d := range w.All() {
		id, err := devices.Resolve(t.Context(), d.Addr, now)
		if err != nil {
			t.Fatal(err)
		}
		if id != int64(deviceID(i)) {
			t.Errorf("%s at %s is device %d, want %d", d.Name, d.Addr, id, deviceID(i))
		}
	}
	wantDevices()

	// The log deletes by the real clock, the seeded week is long gone there.
	const forEver = 100 * 365 * 24 * time.Hour
	l := querylog.New(querylog.Options{DB: db, Device: devices.Resolve, Log: log, Keep: forEver, KeepHours: forEver})
	const asked = "www.live.example"
	l.Record(event.Event{
		Time: now, Client: w.Sensor().Addr, Name: asked, Qtype: dns.TypeA, Result: event.Allowed,
		Answer: netip.MustParseAddr("198.51.100.1"), Duration: time.Millisecond,
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); l.Run(ctx) }()
	cancel() // what is queued is written on the way out
	waittest.Done(t, "the query log to stop", done)

	want := int64(deviceID(slices.Index(w.All(), w.Sensor())))
	if id := count(t, db, `SELECT device_id FROM query WHERE name = ?`, asked); id != want {
		t.Errorf("the live query belongs to device %d, want %d", id, want)
	}
	wantDevices()
}

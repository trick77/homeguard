package querylog

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/ship/kit/waittest"
)

var (
	client = netip.MustParseAddr("192.0.2.1")
	// t0 is the start of an hour.
	t0 = time.UnixMilli(1_800_000_000_000)
)

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	exec(t, st.DB, `INSERT INTO device (id, first_seen, last_seen) VALUES (1, 1, 1)`)
	return st.DB
}

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func want(t *testing.T, db *sql.DB, n int, query string, args ...any) {
	t.Helper()
	if got := count(t, db, query, args...); got != n {
		t.Errorf("%s = %d, want %d", query, got, n)
	}
}

func newLog(db *sql.DB, change func(*Options)) *Log {
	o := Options{
		DB:     db,
		Device: func(context.Context, netip.Addr, time.Time) (int64, error) { return 1, nil },
		Log:    slog.New(slog.DiscardHandler),
	}
	if change != nil {
		change(&o)
	}
	l := New(o)
	l.grace = waittest.HangGuard
	return l
}

// start runs l; stop ends it and waits.
func start(t *testing.T, l *Log) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); l.Run(ctx) }()
	t.Cleanup(cancel)
	return func() {
		t.Helper()
		cancel()
		waittest.Done(t, "Run returned", done)
	}
}

func ev(at time.Time, r event.Result, cached bool) event.Event {
	return event.Event{Time: at, Client: client, Name: "a.example", Qtype: 1, Result: r, Cached: cached}
}

func TestEventsLand(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	stop := start(t, l)
	full := ev(t0.Add(time.Minute), event.ThreatBlocked, false)
	full.Rcode, full.ListID, full.Rule = 3, 7, "example"
	full.Answer, full.Duration = netip.MustParseAddr("2001:db8::1"), 12*time.Millisecond
	l.Record(full)
	waittest.For(t, "event written while running", func() bool { return count(t, db, `SELECT count(*) FROM query`) == 1 })
	l.Record(ev(t0, event.Allowed, true))
	l.Record(ev(t0.Add(59*time.Minute), event.Allowed, true))
	l.Record(ev(t0.Add(time.Hour), event.Allowed, true))
	l.Record(ev(t0, event.Blocked, false))
	stop() // writes the rest

	want(t, db, 5, `SELECT count(*) FROM query WHERE device_id = 1 AND client_ip = '192.0.2.1'`)
	want(t, db, 1, `SELECT count(*) FROM query WHERE ts = ? AND name = 'a.example' AND qtype = 1 AND cached = 0
		AND result = 'threat_blocked' AND rcode = 3 AND list_id = 7 AND rule = 'example' AND answer_ip = '2001:db8::1'
		AND duration_ms = 12`, full.Time.UnixMilli())
	want(t, db, 4, `SELECT count(*) FROM query WHERE list_id IS NULL AND answer_ip = ''`)
	hour := `SELECT count FROM query_hour WHERE hour = ? AND result = ? AND cached = ?`
	want(t, db, 2, hour, t0.UnixMilli(), "allowed", 1)
	want(t, db, 1, hour, t0.Add(time.Hour).UnixMilli(), "allowed", 1)
	want(t, db, 1, hour, t0.UnixMilli(), "blocked", 0)
	want(t, db, 1, hour, t0.UnixMilli(), "threat_blocked", 0)
	want(t, db, 5, `SELECT queries FROM device`)
	want(t, db, 2, `SELECT blocked FROM device`)
	if n, last := l.Dropped(); n != 0 || !last.IsZero() {
		t.Errorf("dropped = %d, %s", n, last)
	}
}

func TestHoursAddUp(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	for range 2 {
		l.flush(t.Context(), []event.Event{ev(t0, event.Allowed, false), ev(t0, event.Allowed, false)})
	}
	want(t, db, 4, `SELECT count FROM query_hour`)
}

// The counters of the top lists.
func TestTopHours(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	next := t0.Add(time.Hour)
	other := ev(t0, event.Blocked, false)
	other.Name = "b.example"
	for range 2 {
		l.flush(t.Context(), []event.Event{
			ev(t0, event.Allowed, false), ev(next.Add(-time.Millisecond), event.Blocked, false),
			ev(t0, event.ThreatBlocked, false), other, ev(next, event.Blocked, false),
		})
	}
	const device = `SELECT count(*) FROM device_hour WHERE hour = ? AND device_id = 1 AND queries = ? AND blocked = ?`
	want(t, db, 1, device, t0.UnixMilli(), 8, 6)
	want(t, db, 1, device, next.UnixMilli(), 2, 2)
	const name = `SELECT count FROM blocked_hour WHERE hour = ? AND name = ? AND result = ?`
	want(t, db, 2, name, t0.UnixMilli(), "a.example", "blocked")
	want(t, db, 2, name, t0.UnixMilli(), "a.example", "threat_blocked")
	want(t, db, 2, name, t0.UnixMilli(), "b.example", "blocked")
	want(t, db, 2, name, next.UnixMilli(), "a.example", "blocked")
	want(t, db, 4, `SELECT count(*) FROM blocked_hour`)

	l.chunk = 1                                // more than one chunk
	l.prune(t.Context(), t0.Add(maxKeepNames)) // the statistics show as much of them
	want(t, db, 2, `SELECT count(*) FROM device_hour`)
	want(t, db, 4, `SELECT count(*) FROM blocked_hour`)
	l.prune(t.Context(), next.Add(maxKeepNames))
	for _, table := range []string{"device_hour", "blocked_hour"} {
		want(t, db, 1, `SELECT count(*) FROM `+table)
		want(t, db, 1, `SELECT count(*) FROM `+table+` WHERE hour = ?`, next.UnixMilli())
	}
}

func TestWithoutDevice(t *testing.T) {
	for name, device := range map[string]func(context.Context, netip.Addr, time.Time) (int64, error){
		"unresolved": func(context.Context, netip.Addr, time.Time) (int64, error) { return 0, errors.New("no") },
		"deleted":    func(context.Context, netip.Addr, time.Time) (int64, error) { return 99, nil },
	} {
		t.Run(name, func(t *testing.T) {
			db := openDB(t)
			l := newLog(db, func(o *Options) { o.Device = device })
			l.flush(t.Context(), []event.Event{ev(t0, event.Blocked, false)})
			want(t, db, 1, `SELECT count(*) FROM query WHERE device_id IS NULL`)
			want(t, db, 0, `SELECT count(*) FROM device_hour`)
			want(t, db, 1, `SELECT count FROM blocked_hour`)
			want(t, db, 1, `SELECT count FROM query_hour`)
			if n, _ := l.Dropped(); n != 0 {
				t.Errorf("dropped = %d", n)
			}
		})
	}
}

func TestFullBuffer(t *testing.T) {
	db := openDB(t)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	l := newLog(db, func(o *Options) {
		o.Buffer = 2
		o.Device = func(context.Context, netip.Addr, time.Time) (int64, error) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			return 1, nil
		}
	})
	stop := start(t, l)
	e := ev(t0, event.Allowed, false)
	l.Record(e)
	waittest.Recv(t, "writer blocked", entered)

	recorded := make(chan struct{})
	go func() {
		defer close(recorded)
		for range 5 {
			l.Record(e)
		}
	}()
	waittest.Done(t, "Record returned with the writer blocked", recorded)
	if n, last := l.Dropped(); n != 3 || last.IsZero() {
		t.Errorf("dropped = %d, %s, want 3", n, last)
	}
	close(release)
	stop()
	want(t, db, 3, `SELECT count(*) FROM query`)
	want(t, db, 3, `SELECT count FROM stat_hour WHERE kind = 'name'`)
}

// stats returns every row of stat_hour with its count.
func stats(t *testing.T, db *sql.DB) map[statKey]int {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT hour, kind, key, count FROM stat_hour`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	got := make(map[statKey]int)
	for rows.Next() {
		var k statKey
		var n int
		if err := rows.Scan(&k.hour, &k.kind, &k.key, &n); err != nil {
			t.Fatal(err)
		}
		got[k] = n
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestStats(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	hit := ev(t0, event.Allowed, true)
	miss := ev(t0.Add(time.Minute), event.Allowed, false)
	miss.Upstream, miss.Qtype, miss.Duration = true, 28, 12*time.Millisecond
	failed := ev(t0, event.Allowed, false)
	failed.Name, failed.Upstream, failed.Rcode, failed.Duration = "gone.example", true, 3, 6*time.Second
	rewritten := ev(t0, event.Allowed, true) // its target was looked up
	rewritten.Name, rewritten.Rewritten, rewritten.Upstream = "rewritten.example", true, true
	ad := ev(t0, event.Blocked, false)
	ad.Name, ad.ListID = "ad.example", 7
	threat := ev(t0, event.ThreatBlocked, false)
	threat.Name = "threat.example"
	root := ev(t0.Add(time.Hour), event.Allowed, true)
	root.Name, root.Upstream = "", true    // cache wins
	engine := ev(t0, event.Blocked, false) // no list and no rule of the owner's
	engine.Name, engine.SafeSearch = "engine.example", true
	batch := []event.Event{hit, miss, failed, rewritten, ad, threat, root, engine}

	h, next := t0.UnixMilli(), t0.Add(time.Hour).UnixMilli()
	safeSearch := strconv.FormatInt(store.StatSafeSearchID, 10)
	wanted := map[statKey]int{
		{h, store.StatBlocked, safeSearch}:       1,
		{h, store.StatName, "engine.example"}:    1,
		{h, store.StatQtype, "1"}:                6,
		{h, store.StatQtype, "28"}:               1,
		{h, store.StatRcode, "0"}:                6,
		{h, store.StatRcode, "3"}:                1,
		{h, store.StatTimeCache, "1"}:            1,
		{h, store.StatTimeUpstream, "20"}:        1,
		{h, store.StatTimeUpstream, "5001"}:      1,
		{h, store.StatBlocked, "7"}:              1,
		{h, store.StatBlockedThreats, "0"}:       1,
		{h, store.StatName, "a.example"}:         2,
		{h, store.StatName, "gone.example"}:      1,
		{h, store.StatName, "rewritten.example"}: 1,
		{h, store.StatName, "ad.example"}:        1,
		{h, store.StatName, "threat.example"}:    1,
		{next, store.StatQtype, "1"}:             1,
		{next, store.StatRcode, "0"}:             1,
		{next, store.StatTimeCache, "1"}:         1,
	}
	l.flush(t.Context(), batch)
	if got := stats(t, db); !maps.Equal(got, wanted) {
		t.Errorf("stat_hour = %v, want %v", got, wanted)
	}

	// A second batch adds to the same rows.
	l.flush(t.Context(), batch)
	for k := range wanted {
		wanted[k] *= 2
	}
	if got := stats(t, db); !maps.Equal(got, wanted) {
		t.Errorf("stat_hour after two batches = %v, want %v", got, wanted)
	}
}

func TestRouted(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	asked, cached := ev(t0, event.Allowed, false), ev(t0, event.Allowed, true)
	asked.Upstream, asked.Duration = true, 20*time.Millisecond
	asked.Route, cached.Route = 3, 3
	usual := asked
	usual.Route = 0
	l.flush(t.Context(), []event.Event{asked, cached, usual})
	want(t, db, 2, `SELECT count(*) FROM query WHERE route_id = 3`)
	want(t, db, 1, `SELECT count(*) FROM query WHERE route_id IS NULL`)
	for _, table := range []string{"stat_hour", "stat_slot"} {
		want(t, db, 1, `SELECT count FROM `+table+` WHERE kind = 'time_upstream' AND key = 'route 3 20'`)
		want(t, db, 1, `SELECT count FROM `+table+` WHERE kind = 'time_upstream' AND key = '20'`)
		want(t, db, 1, `SELECT sum(count) FROM `+table+` WHERE kind = 'time_cache'`)
	}
}

func TestSlots(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	first := ev(t0, event.Allowed, true)
	last := ev(t0.Add(store.Slot-time.Millisecond), event.Allowed, false)
	last.Upstream, last.Duration = true, 12*time.Millisecond
	rewritten := ev(t0, event.Allowed, true)
	rewritten.Rewritten, rewritten.Upstream = true, true
	next := ev(t0.Add(store.Slot), event.Allowed, false) // neither from the cache nor an upstream
	batch := []event.Event{
		first, last, rewritten, next, ev(t0, event.Blocked, false), ev(t0.Add(store.Slot), event.ThreatBlocked, false),
	}
	for range 2 { // the second batch adds to the same rows
		l.flush(t.Context(), batch)
	}
	one, two := t0.UnixMilli(), t0.Add(store.Slot).UnixMilli()
	wanted := map[slotKey]int{
		{one, store.SlotAllowed, ""}:        6,
		{one, store.SlotAllowedCached, ""}:  4,
		{one, store.SlotBlocked, ""}:        2,
		{one, store.SlotTimeCache, "1"}:     2,
		{one, store.SlotTimeUpstream, "20"}: 2,
		{two, store.SlotAllowed, ""}:        2,
		{two, store.SlotThreatBlocked, ""}:  2,
	}
	want(t, db, len(wanted), `SELECT count(*) FROM stat_slot`)
	for k, n := range wanted {
		want(t, db, n, `SELECT coalesce(sum(count), 0) FROM stat_slot WHERE slot = ? AND kind = ? AND key = ?`,
			k.slot, k.kind, k.key)
	}
}

func TestPrune_slots(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	l.chunk = 2 // more than one chunk
	l.SetKeep(day, day)
	const slots = 48 * time.Hour / store.Slot
	for i := range slots + 5 { // the last ones before the 48 hours
		l.flush(t.Context(), []event.Event{ev(t0.Add(-(i+1)*store.Slot), event.Allowed, true)})
	}
	want(t, db, 3*int(slots+5), `SELECT count(*) FROM stat_slot`)
	l.prune(t.Context(), t0)
	want(t, db, 3*int(slots), `SELECT count(*) FROM stat_slot`)
	want(t, db, 3*int(slots), `SELECT count(*) FROM stat_slot WHERE slot >= ?`, t0.Add(-48*time.Hour).UnixMilli())
}

func TestDropped_countsTheLastHour(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLog(nil, nil)
		want := func(n uint64) {
			t.Helper()
			if got, _ := l.Dropped(); got != n {
				t.Errorf("dropped = %d, want %d", got, n)
			}
		}
		want(0)
		l.drop(300)
		time.Sleep(30 * time.Minute)
		l.drop(2)
		l.drop(1)
		want(303)
		time.Sleep(29 * time.Minute)
		want(303)
		time.Sleep(time.Minute)
		want(3)
		// Long after, in the same place of the ring as the last ones.
		time.Sleep(48*time.Hour + 30*time.Minute)
		want(0)
		l.drop(5)
		want(5)
	})
}

func TestFailedWrite(t *testing.T) {
	db := openDB(t)
	var out bytes.Buffer // read after Run returned
	l := newLog(db, func(o *Options) { o.Log = slog.New(slog.NewTextHandler(&out, nil)) })
	_ = db.Close()
	stop := start(t, l)
	for i := range uint64(2) { // the second only counts if the writer survived the first
		l.Record(ev(t0, event.Allowed, false))
		waittest.For(t, "drop counted", func() bool { n, _ := l.Dropped(); return n > i })
	}
	stop()
	if n, last := l.Dropped(); n != 2 || last.IsZero() {
		t.Errorf("dropped = %d, %s, want 2", n, last)
	}
	if n := strings.Count(out.String(), "writing the query log failed"); n == 0 {
		t.Error("nothing logged")
	}
}

func TestWarnIsLimited(t *testing.T) {
	var out bytes.Buffer
	l := newLog(nil, func(o *Options) { o.Log = slog.New(slog.NewTextHandler(&out, nil)) })
	last := time.Now().Add(time.Hour) // warned just now, however slow the test
	l.warn(&last, "early")
	last = time.Now().Add(-warnEvery)
	l.warn(&last, "due")
	if s := out.String(); strings.Contains(s, "early") || !strings.Contains(s, "due") {
		t.Errorf("logged %q", s)
	}
}

func TestPrune(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	now := t0
	old, kept := now.Add(-defaultKeep-time.Millisecond), now.Add(-defaultKeep)
	// More than one chunk.
	exec(t, db, `WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO query (ts, client_ip, name, qtype, result, cached, rcode, duration_ms)
		SELECT ?, '192.0.2.1', 'a.example', 1, 'allowed', 0, 0, 1 FROM n`, 2*pruneChunk+1, old.UnixMilli())
	l.flush(t.Context(), []event.Event{ev(old, event.Allowed, false), ev(kept, event.Allowed, false)})
	exec(t, db, `INSERT INTO query_hour (hour, result, cached, count) VALUES (?, 'allowed', 0, 1)`,
		now.Add(-defaultKeepHours-time.Hour).UnixMilli())
	want(t, db, 2*pruneChunk+3, `SELECT count(*) FROM query`)
	hours := count(t, db, `SELECT count(*) FROM query_hour`)

	l.prune(t.Context(), now)
	want(t, db, 1, `SELECT count(*) FROM query`)
	want(t, db, 1, `SELECT count(*) FROM query WHERE ts = ?`, kept.UnixMilli())
	want(t, db, hours-1, `SELECT count(*) FROM query_hour`)
}

const day = 24 * time.Hour

// prune does what Run does when a prune is due and nothing else is.
func (l *Log) prune(ctx context.Context, now time.Time) {
	for table := 0; table < len(pruned); {
		table = l.pruneNext(ctx, table, now)
	}
}

// backlog is a Log on a database with 100 rows of 20 days ago in each table, all within the retention, and chunks of
// 10. onBatch is called by the writer for every batch.
func backlog(t *testing.T, onBatch func()) (*Log, *sql.DB) {
	t.Helper()
	db := openDB(t)
	// Two connections in each other's way sleep inside SQLite, on the bubble's clock.
	db.SetMaxOpenConns(1)
	old := time.Now().Add(-20 * day).Truncate(time.Hour)
	const n = `WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100) `
	exec(t, db, n+`INSERT INTO query (ts, client_ip, name, qtype, result, cached, rcode, duration_ms)
		SELECT ?, '192.0.2.1', 'old.example', 1, 'allowed', 0, 0, 1 FROM n`, old.UnixMilli())
	exec(t, db, n+`INSERT INTO query_hour (hour, result, cached, count) SELECT ? - i * 3600000, 'allowed', 0, 1 FROM n`,
		old.UnixMilli())
	l := newLog(db, func(o *Options) {
		o.Device = func(context.Context, netip.Addr, time.Time) (int64, error) {
			onBatch()
			return 1, nil
		}
	})
	l.chunk = 10
	return l, db
}

func (l *Log) recordBatch() {
	for range batchSize {
		l.Record(ev(time.Now(), event.Allowed, false))
	}
}

// Whatever comes in while a backlog is deleted is written in between, chunk by chunk.
func TestPrune_eventsGoOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const batches = 5
		var l *Log
		written := 0 // batches, the writer's own
		l, db := backlog(t, func() {
			if written++; written == 1 {
				l.SetKeep(10*day, 10*day)
			}
			if written < batches {
				l.recordBatch()
			}
		})
		// How much of the backlog was left at each new row.
		exec(t, db, `CREATE TABLE seen (n INTEGER)`)
		exec(t, db, `CREATE TRIGGER see AFTER INSERT ON query BEGIN
			INSERT INTO seen SELECT count(*) FROM query WHERE ts < NEW.ts - 86400000; END`)
		l.recordBatch()
		stop := start(t, l)
		synctest.Wait() // the clock stands still until the writer is idle, so no flush was due
		want(t, db, batches*batchSize, `SELECT count(*) FROM seen`)
		// A chunk at most before each batch, and the deleting had begun by the last one.
		if n := count(t, db, `SELECT min(n) FROM seen`); n < 100-batches*l.chunk || n == 100 {
			t.Errorf("%d old rows left at the last batch", n)
		}
		want(t, db, 0, `SELECT count(*) FROM query WHERE name = 'old.example'`)
		want(t, db, 1, `SELECT count(*) FROM query_hour`)
		stop()
	})
}

func TestPrune_shutdownDoesNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var l *Log
		l, db := backlog(t, func() {
			l.SetKeep(10*day, 10*day)
			cancel()
		})
		l.recordBatch()
		l.Run(ctx)
		want(t, db, 100, `SELECT count(*) FROM query WHERE name = 'old.example'`)
		want(t, db, batchSize, `SELECT count(*) FROM query WHERE name = 'a.example'`)
	})
}

// addOld writes one query and its hour counter for each age.
func addOld(t *testing.T, l *Log, now time.Time, ages ...time.Duration) {
	t.Helper()
	for _, age := range ages {
		l.flush(t.Context(), []event.Event{ev(now.Add(-age), event.Allowed, false)})
	}
	want(t, l.opt.DB, len(ages), `SELECT count(*) FROM query`)
	want(t, l.opt.DB, len(ages), `SELECT count(*) FROM query_hour`)
}

func TestPrune_default(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	addOld(t, l, t0, 29*day, 31*day)
	l.prune(t.Context(), t0)
	want(t, db, 1, `SELECT count(*) FROM query`)
	want(t, db, 1, `SELECT count(*) FROM query WHERE ts = ?`, t0.Add(-29*day).UnixMilli())
	want(t, db, 2, `SELECT count(*) FROM query_hour`)
}

func TestPrune_stats(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	l.chunk = 2 // more than one chunk
	addOld(t, l, t0, day, 30*day, 31*day, 32*day, 90*day, 91*day, 92*day, 93*day)
	left := func(names, types int) {
		t.Helper()
		l.prune(t.Context(), t0)
		want(t, db, names, `SELECT count(*) FROM stat_hour WHERE kind = 'name'`)
		want(t, db, types, `SELECT count(*) FROM stat_hour WHERE kind = 'qtype'`)
	}
	left(2, 5)
	want(t, db, 2, `SELECT count(*) FROM stat_hour WHERE kind = 'name' AND hour >= ?`, t0.Add(-30*day).UnixMilli())
	l.SetKeep(0, 31*day)
	left(2, 3)
	l.SetKeep(0, 10*day) // shorter than what names get at most
	left(1, 1)
}

func TestPrune_everyKindOfStats(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	l.chunk = 2 // more than one chunk
	for _, kind := range store.StatKinds {
		for _, age := range []time.Duration{day, 91 * day, 92 * day, 93 * day, 94 * day, 95 * day} {
			exec(t, db, `INSERT INTO stat_hour (hour, kind, key, count) VALUES (?, ?, '1', 1)`,
				t0.Add(-age).UnixMilli(), kind)
		}
	}
	stat := slices.IndexFunc(pruned, func(p prunable) bool { return len(p.args) > 0 })
	if n, err := l.deleteChunk(t.Context(), pruned[stat], t0); n != 2 || err != nil {
		t.Errorf("a chunk = %d rows, %v, want 2", n, err)
	}
	l.prune(t.Context(), t0)
	want(t, db, len(store.StatKinds), `SELECT count(*) FROM stat_hour`)
	want(t, db, len(store.StatKinds), `SELECT count(*) FROM stat_hour WHERE hour = ?`, t0.Add(-day).UnixMilli())
}

// A chunk holds the write lock: it must not walk the rows of other kinds, or those that stay.
func TestPrune_statsUseTheKey(t *testing.T) {
	db := openDB(t)
	for _, p := range pruned {
		if !strings.Contains(p.query, "stat_hour") {
			continue
		}
		searches := 0
		rows, err := db.QueryContext(t.Context(), `EXPLAIN QUERY PLAN `+p.query, append(slices.Clone(p.args), 1, 1)...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(detail, "stat_hour") {
				continue
			}
			searches++
			if !strings.Contains(detail, "PRIMARY KEY (kind=? AND hour<?)") {
				t.Errorf("%s %v\nplan: %s", p.query, p.args, detail)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if searches != 2 {
			t.Errorf("%s\nreads stat_hour %d times, want for the chunk's end and to delete", p.query, searches)
		}
	}
}

func TestSetKeep_prunesAtOnce(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	addOld(t, l, time.Now(), day, 20*day, 100*day)
	stop := start(t, l)
	// The counters go after the queries: once the oldest is gone, both are pruned.
	waittest.For(t, "pruned at start", func() bool { return count(t, db, `SELECT count(*) FROM query_hour`) <= 2 })
	want(t, db, 2, `SELECT count(*) FROM query`)
	want(t, db, 2, `SELECT count(*) FROM query_hour`)

	l.SetKeep(10*day, 0)
	waittest.For(t, "queries pruned", func() bool { return count(t, db, `SELECT count(*) FROM query`) <= 1 })
	l.SetKeep(0, 10*day)
	waittest.For(t, "counters pruned", func() bool { return count(t, db, `SELECT count(*) FROM query_hour`) <= 1 })
	stop()
	want(t, db, 1, `SELECT count(*) FROM query`)
	want(t, db, 1, `SELECT count(*) FROM query_hour`)
}

func TestSetKeep_zeroKeepsThePeriod(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	addOld(t, l, t0, day, 20*day, 50*day, 100*day)
	queries, hours := `SELECT count(*) FROM query`, `SELECT count(*) FROM query_hour`
	for _, c := range []struct {
		keep, keepHours time.Duration
		queries, hours  int
	}{
		{0, 0, 2, 3},
		{-1, 40 * day, 2, 2},
		{10 * day, -1, 1, 2},
		{0, 10 * day, 1, 1},
	} {
		l.SetKeep(c.keep, c.keepHours)
		l.prune(t.Context(), t0)
		want(t, db, c.queries, queries)
		want(t, db, c.hours, hours)
	}
}

func TestPrune_goesOnAfterAnError(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	addOld(t, l, time.Now(), 100*day)
	exec(t, db, `CREATE TRIGGER broken BEFORE DELETE ON query BEGIN SELECT RAISE(ABORT, 'broken'); END`)
	stop := start(t, l)
	waittest.For(t, "counters pruned", func() bool { return count(t, db, `SELECT count(*) FROM query_hour`) == 0 })
	want(t, db, 1, `SELECT count(*) FROM query`)

	exec(t, db, `DROP TRIGGER broken`)
	l.SetKeep(0, 0)
	waittest.For(t, "queries pruned", func() bool { return count(t, db, `SELECT count(*) FROM query`) == 0 })
	stop()
}

func TestNote(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	for _, c := range []struct {
		name       string
		result     event.Result
		passed     event.Result
		rewritten  bool
		safeSearch bool
		note       string
	}{
		{"paused.example", event.Allowed, event.Blocked, false, false, store.NotePaused},
		{"rewritten.example", event.Allowed, "", true, false, store.NoteRewritten},
		{"both.example", event.Allowed, event.ThreatBlocked, true, false, store.NotePaused},
		{"neither.example", event.Allowed, "", false, false, ""},
		{"safe.example", event.Allowed, "", false, true, store.NoteSafeSearch},
		{"unsafe.example", event.Blocked, "", false, true, store.NoteSafeSearch}, // an engine without a safe mode
		{"paused-safe.example", event.Allowed, event.Blocked, false, true, store.NotePaused},
		{"rewritten-safe.example", event.Allowed, "", true, true, store.NoteRewritten},
	} {
		e := ev(t0, c.result, false)
		e.Name, e.Passed, e.Rewritten, e.SafeSearch = c.name, c.passed, c.rewritten, c.safeSearch
		l.flush(t.Context(), []event.Event{e})
		want(t, db, 1, `SELECT count(*) FROM query WHERE name = ? AND result = ? AND note = ?`,
			c.name, string(c.result), c.note)
	}
	want(t, db, 7, `SELECT count FROM query_hour WHERE result = 'allowed'`)
	want(t, db, 1, `SELECT count FROM query_hour WHERE result = 'blocked'`)
	want(t, db, 1, `SELECT blocked FROM device`)
}

// What was refused without a list has its note and, unless it is a threat, a row of its own among the lists.
func TestRefusedWithoutList(t *testing.T) {
	const ads, threats = store.StatBlocked, store.StatBlockedThreats
	for _, c := range []struct {
		name   string
		result event.Result
		change func(*event.Event)
		note   string
		kind   string // "": not counted as blocked
		id     int64
	}{
		{"paused and rewritten", event.Allowed, func(e *event.Event) { e.Passed, e.Rewritten = event.ThreatBlocked, true },
			store.NotePaused, "", 0},
		{"frozen", event.Blocked, func(e *event.Event) { e.Frozen = true }, store.NoteFrozen, ads, store.StatFrozenID},
		{"frozen, a resolver", event.Blocked, func(e *event.Event) { e.Frozen, e.OwnDNS = true, true },
			store.NoteFrozen, ads, store.StatFrozenID},
		{"resolver refused", event.Blocked, func(e *event.Event) { e.OwnDNS = true },
			store.NoteBypass, ads, store.StatOwnDNSID},
		{"resolver and Safe Search", event.Blocked, func(e *event.Event) { e.OwnDNS, e.SafeSearch = true, true },
			store.NoteBypass, ads, store.StatOwnDNSID},
		{"banned", event.Blocked, func(e *event.Event) { e.Banned = true }, store.NoteBanned, ads, store.StatBannedID},
		{"service", event.Blocked, func(e *event.Event) { e.Service = true }, store.NoteService, ads, store.StatServiceID},
		{"service, paused", event.Allowed, func(e *event.Event) { e.Service, e.Passed = true, event.Blocked },
			store.NotePaused, "", 0},
		{"into the home", event.Blocked, func(e *event.Event) { e.Rebind = true }, store.NoteRebind, ads, store.StatRebindID},
		{"into the home, paused", event.Allowed, func(e *event.Event) { e.Rebind, e.Passed = true, event.Blocked },
			store.NotePaused, "", 0},
		{"resolver seen", event.Allowed, func(e *event.Event) { e.OwnDNS = true }, "", "", 0},
		{"resolver on a threat list", event.ThreatBlocked, func(e *event.Event) { e.OwnDNS, e.ListID = true, 7 },
			"", threats, 7},
		{"resolver rewritten", event.Allowed, func(e *event.Event) { e.OwnDNS, e.Rewritten = true, true },
			store.NoteRewritten, "", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := openDB(t)
			e := ev(t0, c.result, false)
			c.change(&e)
			newLog(db, nil).flush(t.Context(), []event.Event{e})
			want(t, db, 1, `SELECT count(*) FROM query WHERE note = ?`, c.note)
			blocked := 0
			if c.kind != "" {
				blocked = 1
			}
			want(t, db, blocked, `SELECT count(*) FROM stat_hour WHERE kind IN (?, ?)`, ads, threats)
			want(t, db, blocked, `SELECT count(*) FROM stat_hour WHERE kind = ? AND key = ?`,
				c.kind, strconv.FormatInt(c.id, 10))
		})
	}
}

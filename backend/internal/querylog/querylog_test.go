package querylog

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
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
	l.Record(ev(t0, event.AdBlocked, false))
	stop() // writes the rest

	want(t, db, 5, `SELECT count(*) FROM query WHERE device_id = 1 AND client_ip = '192.0.2.1'`)
	want(t, db, 1, `SELECT count(*) FROM query WHERE ts = ? AND name = 'a.example' AND qtype = 1 AND cached = 0
		AND result = 'threat_blocked' AND rcode = 3 AND list_id = 7 AND rule = 'example' AND answer_ip = '2001:db8::1'
		AND duration_ms = 12`, full.Time.UnixMilli())
	want(t, db, 4, `SELECT count(*) FROM query WHERE list_id IS NULL AND answer_ip = ''`)
	hour := `SELECT count FROM query_hour WHERE hour = ? AND result = ? AND cached = ?`
	want(t, db, 2, hour, t0.UnixMilli(), "allowed", 1)
	want(t, db, 1, hour, t0.Add(time.Hour).UnixMilli(), "allowed", 1)
	want(t, db, 1, hour, t0.UnixMilli(), "ad_blocked", 0)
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

func TestWithoutDevice(t *testing.T) {
	for name, device := range map[string]func(context.Context, netip.Addr, time.Time) (int64, error){
		"unresolved": func(context.Context, netip.Addr, time.Time) (int64, error) { return 0, errors.New("no") },
		"deleted":    func(context.Context, netip.Addr, time.Time) (int64, error) { return 99, nil },
	} {
		t.Run(name, func(t *testing.T) {
			db := openDB(t)
			l := newLog(db, func(o *Options) { o.Device = device })
			l.flush(t.Context(), []event.Event{ev(t0, event.Allowed, false)})
			want(t, db, 1, `SELECT count(*) FROM query WHERE device_id IS NULL`)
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

func TestSetKeep_prunesAtOnce(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	addOld(t, l, time.Now(), day, 20*day, 100*day)
	stop := start(t, l)
	// The counters go last: once the oldest is gone, the prune at start is over.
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
		name      string
		passed    event.Result
		rewritten bool
		note      string
	}{
		{"paused.example", event.AdBlocked, false, store.NotePaused},
		{"rewritten.example", "", true, store.NoteRewritten},
		{"both.example", event.ThreatBlocked, true, store.NotePaused},
		{"neither.example", "", false, ""},
	} {
		e := ev(t0, event.Allowed, false)
		e.Name, e.Passed, e.Rewritten = c.name, c.passed, c.rewritten
		l.flush(t.Context(), []event.Event{e})
		want(t, db, 1, `SELECT count(*) FROM query WHERE name = ? AND result = 'allowed' AND note = ?`, c.name, c.note)
	}
	want(t, db, 4, `SELECT count FROM query_hour WHERE result = 'allowed'`)
	want(t, db, 0, `SELECT blocked FROM device`)
}

package stats

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/ship/kit/waittest"
)

// t0 is the start of an hour.
var t0 = time.UnixMilli(1_800_000_000_000)

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st.DB
}

func exec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// rows returns stat_hour, keyed "hours after t0/kind/key".
func rows(t *testing.T, db *sql.DB) map[string]int64 {
	t.Helper()
	res, err := db.QueryContext(t.Context(), `SELECT hour, kind, key, count FROM stat_hour`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Close() }()
	got := make(map[string]int64)
	for res.Next() {
		var hour, n int64
		var kind, key string
		if err := res.Scan(&hour, &kind, &key, &n); err != nil {
			t.Fatal(err)
		}
		got[fmt.Sprintf("%v/%s/%s", time.UnixMilli(hour).Sub(t0).Hours(), kind, key)] = n
	}
	if err := res.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

func wantRows(t *testing.T, db *sql.DB, want map[string]int64) {
	t.Helper()
	if got := rows(t, db); !maps.Equal(got, want) {
		t.Errorf("stat_hour = %v, want %v", got, want)
	}
}

// source is a fake proxy with a clock.
type source struct {
	mu    sync.Mutex
	next  dnsproxy.Counters
	now   time.Time
	takes int
}

func (s *source) set(now time.Time, c dnsproxy.Counters) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now, s.next = now, c
}

func (s *source) take() dnsproxy.Counters {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.takes++
	c := s.next
	s.next = dnsproxy.Counters{}
	return c
}

func (s *source) taken() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.takes
}

func (s *source) clock() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

func newCollector(db *sql.DB, every time.Duration) (*Collector, *source) {
	s := &source{now: t0}
	c := New(Options{DB: db, Take: s.take, Now: s.clock, Log: slog.New(slog.DiscardHandler), Every: every})
	c.grace = waittest.HangGuard
	return c, s
}

// start runs c; stop ends it and waits.
func start(t *testing.T, c *Collector) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx) }()
	t.Cleanup(cancel)
	return func() {
		t.Helper()
		cancel()
		waittest.Done(t, "Run returned", done)
	}
}

func asked(name string, queries uint64) dnsproxy.Counters {
	return dnsproxy.Counters{Upstreams: []dnsproxy.UpstreamCounters{{Upstream: name, Queries: queries}}}
}

func failWrites(t *testing.T, db *sql.DB) {
	t.Helper()
	exec(t, db, `CREATE TRIGGER broken BEFORE INSERT ON stat_hour WHEN NEW.kind = 'limited'
		BEGIN SELECT RAISE(ABORT, 'broken'); END`)
}

func TestWrite(t *testing.T) {
	db := openDB(t)
	c, s := newCollector(db, 0)
	client := netip.MustParseAddr("192.0.2.1")
	s.set(t0.Add(59*time.Minute), dnsproxy.Counters{
		Upstreams: []dnsproxy.UpstreamCounters{
			{Upstream: "udp://192.0.2.53", Queries: 6, Failed: 1, Millis: map[int]uint64{0: 1, 1: 1, 11: 2, 5001: 1}},
			{Upstream: "udp://192.0.2.53", Queries: 1, Millis: map[int]uint64{20: 1}},
			{Upstream: "udp://192.0.2.53", Queries: 8, Route: 3},
		},
		Limited: map[netip.Addr]uint64{client: 3, {}: 4},
	})
	c.write(t.Context())
	want := map[string]int64{
		"0/upstream_queries/udp://192.0.2.53": 7,

		"0/upstream_queries/route 3 udp://192.0.2.53": 8,

		"0/upstream_failed/udp://192.0.2.53":     1,
		"0/upstream_time/udp://192.0.2.53\t1":    2,
		"0/upstream_time/udp://192.0.2.53\t20":   3,
		"0/upstream_time/udp://192.0.2.53\t5001": 1,
		"0/limited/192.0.2.1":                    3,
		"0/limited/":                             4,
	}
	wantRows(t, db, want)

	// The same hour adds up, the next one starts over.
	s.set(t0.Add(59*time.Minute), asked("udp://192.0.2.53", 2))
	c.write(t.Context())
	s.set(t0.Add(time.Hour), asked("udp://192.0.2.53", 5))
	c.write(t.Context())
	want["0/upstream_queries/udp://192.0.2.53"] = 9
	want["1/upstream_queries/udp://192.0.2.53"] = 5
	wantRows(t, db, want)
}

func TestWrite_limitedOfTheSlot(t *testing.T) {
	db := openDB(t)
	c, s := newCollector(db, 0)
	client := netip.MustParseAddr("192.0.2.1")
	for _, at := range []time.Duration{10 * time.Minute, 20*time.Minute - 1, 20 * time.Minute} {
		s.set(t0.Add(at), dnsproxy.Counters{Limited: map[netip.Addr]uint64{client: 3, {}: 4}})
		c.write(t.Context())
	}
	s.set(t0.Add(30*time.Minute), asked("udp://192.0.2.53", 1)) // no row without a dropped query
	c.write(t.Context())
	got, err := ReadSlots(t.Context(), db, t0, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var limited []int64
	for _, slot := range got {
		limited = append(limited, slot.Limited)
	}
	equal(t, "limited per slot", limited, []int64{0, 14, 7, 0, 0, 0})
	var n int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM stat_slot`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d rows in stat_slot, %v, want 2", n, err)
	}
}

func TestNothingCountedWritesNothing(t *testing.T) {
	db := openDB(t)
	c, _ := newCollector(db, 0)
	// A transaction would fail on the closed database and warn.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	c.opt.Log = slog.New(slog.NewTextHandler(failWriter{t}, nil))
	c.write(t.Context())
}

type failWriter struct{ t *testing.T }

func (w failWriter) Write(p []byte) (int, error) {
	w.t.Errorf("logged %s", p)
	return len(p), nil
}

func TestLimitedKeepsTheMostFrequent(t *testing.T) {
	db := openDB(t)
	c, s := newCollector(db, 0)
	limited := map[netip.Addr]uint64{{}: 100}
	want := map[string]int64{"0/limited/": 100 + 1 + 2 + 3}
	for i := 1; i <= maxLimited+3; i++ {
		addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		limited[addr] = uint64(i)
		if i > 3 {
			want["0/limited/"+addr.String()] = int64(i)
		}
	}
	s.set(t0, dnsproxy.Counters{Limited: limited})
	c.write(t.Context())
	wantRows(t, db, want)
}

func TestFailedWriteIsKept(t *testing.T) {
	db := openDB(t)
	c, s := newCollector(db, 0)
	failWrites(t, db)
	for round := range 3 {
		counters := asked("a", 2)
		counters.Limited = make(map[netip.Addr]uint64)
		for i := range maxLimited {
			counters.Limited[netip.AddrFrom4([4]byte{10, 0, byte(round), byte(i)})] = 1
		}
		s.set(t0, counters)
		c.write(t.Context())
		if len(c.pending) != 1 || len(c.limited) > maxLimited+1 {
			t.Fatalf("pending: %d counters, %d addresses", len(c.pending), len(c.limited))
		}
	}
	wantRows(t, db, map[string]int64{}) // all or nothing

	exec(t, db, `DROP TRIGGER broken`)
	s.set(t0.Add(time.Hour), asked("a", 1))
	c.write(t.Context())
	c.write(t.Context()) // nothing is written twice
	got := rows(t, db)
	if n := got["1/upstream_queries/a"]; n != 7 {
		t.Errorf("queries = %d, want 7", n)
	}
	var limited int64
	if err := db.QueryRowContext(t.Context(), `SELECT sum(count) FROM stat_hour WHERE kind = 'limited'`).
		Scan(&limited); err != nil {
		t.Fatal(err)
	}
	if limited != 3*maxLimited {
		t.Errorf("limited = %d, want %d", limited, 3*maxLimited)
	}
}

func TestRunGoesOnAfterAFailure(t *testing.T) {
	db := openDB(t)
	c, s := newCollector(db, time.Millisecond)
	failWrites(t, db)
	s.set(t0, dnsproxy.Counters{Limited: map[netip.Addr]uint64{{}: 2}})
	stop := start(t, c)
	waittest.For(t, "takes after the failed write", func() bool { return s.taken() >= 3 })
	wantRows(t, db, map[string]int64{})
	exec(t, db, `DROP TRIGGER broken`)
	waittest.For(t, "row written while running", func() bool { return len(rows(t, db)) == 1 })
	stop()
	wantRows(t, db, map[string]int64{"0/limited/": 2})
}

func TestRunWritesTheRestAtShutdown(t *testing.T) {
	db := openDB(t)
	c, s := newCollector(db, time.Hour)
	stop := start(t, c)
	s.set(t0, asked("a", 3))
	stop()
	if n := s.taken(); n != 1 {
		t.Errorf("%d takes, want 1", n)
	}
	wantRows(t, db, map[string]int64{"0/upstream_queries/a": 3})
}

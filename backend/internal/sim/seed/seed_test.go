package seed

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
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
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/querylog"
	"github.com/trick77/homeguard/internal/sim/world"
	"github.com/trick77/homeguard/internal/store"
)

var testLists = Lists{
	AdsURL: "http://127.0.0.1:8081/ads.txt", ThreatURL: "http://127.0.0.1:8081/threat.txt",
	ResolversURL: "http://127.0.0.1:8081/resolvers.txt", EnginesURL: "http://127.0.0.1:8081/engines.txt",
}

const (
	fewDevices = 4  // one of them quiet, one an Apple device
	allKinds   = 10 // one device of each kind
)

func zurich(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Zurich")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// afternoon is a Wednesday with half of today gone.
func afternoon(t *testing.T) time.Time {
	t.Helper()
	return time.Date(2026, 6, 17, 15, 24, 10, 123456789, zurich(t))
}

// moments runs f at times of day that differ in how much of today there is, and around the clock changes.
func moments(t *testing.T, f func(t *testing.T, now time.Time)) {
	t.Helper()
	loc := zurich(t)
	for name, now := range map[string]time.Time{
		"afternoon":           afternoon(t),
		"midnight":            time.Date(2026, 6, 17, 0, 0, 0, 0, loc),
		"just after midnight": time.Date(2026, 6, 17, 0, 3, 0, 0, loc),
		"spring":              time.Date(2026, 4, 2, 9, 0, 0, 0, loc),
		"first day too long":  time.Date(2026, 10, 31, 23, 50, 0, 0, loc), // it began over 7 * 24 h ago
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f(t, now)
		})
	}
}

func newWorld(t *testing.T, devices int) *world.World {
	t.Helper()
	w, err := world.New(1, devices)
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
	if err := Write(t.Context(), path, w, now, testLists); err != nil {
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
func dump(t *testing.T, db *sql.DB, query string, args ...any) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), query, args...)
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
		w := newWorld(t, fewDevices)
		db := seeded(t, w, now)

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
		if n := count(t, db, `SELECT count(*) FROM device d WHERE (first_seen, last_seen, queries, blocked) IS NOT
			(SELECT min(ts), max(ts), count(*), sum(result <> 'allowed') FROM query WHERE device_id = d.id)`); n != 0 {
			t.Errorf("%d devices do not match their queries", n)
		}
		ads := count(t, db, `SELECT id FROM list WHERE class = 'nuisance'`)
		if n := count(t, db, `SELECT count(*) FROM query WHERE result = 'blocked'`); n == 0 {
			t.Error("nothing blocked")
		}
		if n := count(t, db, `SELECT count(*) FROM query WHERE result = 'threat_blocked' OR note <> ''
			OR result = 'blocked' AND (list_id IS NOT ? OR rule <> name OR cached OR rcode <> 0 OR answer_ip <> '')
			OR result = 'allowed' AND (list_id IS NOT NULL OR rule <> '')`, ads); n != 0 {
			t.Errorf("%d queries are no allowed or ad query of the product", n)
		}
		if n := count(t, db, `SELECT count(*) FROM query WHERE rcode = 3`); n == 0 {
			t.Error("no name that does not exist")
		}
		if n := count(t, db, `SELECT count(*) FROM query WHERE answer_ip <> '' AND (rcode <> 0 OR qtype NOT IN (1, 28)
			OR (qtype = 28) <> (instr(answer_ip, ':') > 0))`); n != 0 {
			t.Errorf("%d queries have an answer their type or code has none of", n)
		}
		for _, table := range []string{"incident", "signal", "normal", "device_domain"} {
			if n := count(t, db, `SELECT count(*) FROM `+table); n != 0 {
				t.Errorf("%d rows in %s", n, table)
			}
		}
		for i, d := range w.All() {
			days := perDay(t, db, now.Location(), `SELECT ts FROM query WHERE device_id = ? AND rcode = 0
				AND result = 'allowed' AND name NOT LIKE '%.lan' AND name NOT LIKE '%.arpa'`, deviceID(i))
			if len(days) != pastDays+1 {
				t.Errorf("%s has answers on %d days, want %d: %v", d.Name, len(days), pastDays+1, days)
			}
		}
	})
}

func TestWrite_deterministic(t *testing.T) {
	t.Parallel()
	now := afternoon(t)
	db, again := seeded(t, newWorld(t, fewDevices), now), seeded(t, newWorld(t, fewDevices), now)
	for _, query := range []string{
		`SELECT * FROM list ORDER BY id`,
		`SELECT * FROM device ORDER BY id`,
		`SELECT * FROM device_addr ORDER BY ip`,
		`SELECT * FROM device_mac ORDER BY mac`,
		`SELECT * FROM query ORDER BY id`,
		`SELECT * FROM query_hour ORDER BY hour, result, cached`,
		`SELECT * FROM device_hour ORDER BY hour, device_id`,
		`SELECT * FROM blocked_hour ORDER BY hour, name, result`,
		`SELECT * FROM stat_hour ORDER BY hour, kind, key`,
		`SELECT * FROM stat_slot ORDER BY slot, kind, key`,
	} {
		got := dump(t, db, query)
		if len(got) == 0 || !slices.Equal(got, dump(t, again, query)) {
			t.Errorf("%s: %d rows, want some and the same ones twice", query, len(got))
		}
	}
}

func TestWrite_nightAndDay(t *testing.T) {
	t.Parallel()
	now := afternoon(t)
	db := seeded(t, newWorld(t, fewDevices), now)
	rows, err := db.QueryContext(t.Context(), `SELECT hour, sum(count) FROM query_hour GROUP BY hour`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	night, evening := 0, 0
	for rows.Next() {
		var hour int64
		var n int
		if err := rows.Scan(&hour, &n); err != nil {
			t.Fatal(err)
		}
		switch h := time.UnixMilli(hour).In(now.Location()).Hour(); {
		case h >= 1 && h <= 5:
			night += n
		case h >= 18 && h <= 22:
			evening += n
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if night == 0 || night*5 >= evening {
		t.Errorf("%d queries from 01 to 05, want some and under 20 %% of the %d from 18 to 22", night, evening)
	}
}

func TestWrite_addresses(t *testing.T) {
	t.Parallel()
	now := afternoon(t)
	w := newWorld(t, fewDevices)
	db := seeded(t, w, now)
	for i, d := range w.All() {
		id := deviceID(i)
		if n := count(t, db, `SELECT count(*) FROM device WHERE id = ? AND mac = ? AND name = ?`,
			id, d.MAC, d.Name+".lan"); n != 1 {
			t.Errorf("%s has not its MAC and name", d.Name)
		}
		want := d.Addrs()
		asking := []netip.Addr{d.V4}
		if d.Apple {
			for n := range TodayTemp + 1 {
				want, asking = append(want, d.Temp(n)), append(asking, d.Temp(n))
			}
		} else {
			asking = d.Addrs()
		}
		if n := count(t, db, `SELECT count(*) FROM device_addr WHERE device_id = ?`, id); n != int64(len(want)) {
			t.Errorf("%s has %d addresses, want %d", d.Name, n, len(want))
		}
		for _, addr := range want {
			if n := count(t, db, `SELECT count(*) FROM device_addr WHERE device_id = ? AND ip = ? AND last_seen =
				coalesce((SELECT max(ts) FROM query WHERE client_ip = ip),
				(SELECT first_seen FROM device WHERE id = device_id))`, id, addr.String()); n != 1 {
				t.Errorf("%s: %s is missing or not last seen with its last query", d.Name, addr)
			}
		}
		var total, v6 int64
		for _, addr := range asking {
			n := count(t, db, `SELECT count(*) FROM query WHERE device_id = ? AND client_ip = ?`, id, addr.String())
			if n == 0 {
				t.Errorf("%s never asks from %s", d.Name, addr)
			}
			if total += n; addr.Is6() {
				v6 += n
			}
		}
		if n := count(t, db, `SELECT count(*) FROM query WHERE device_id = ?`, id); n != total {
			t.Errorf("%s asks %d times from other addresses", d.Name, n-total)
		}
		if share := float64(v6) / float64(total); !d.Quiet && (share < 0.4 || share > 0.6) {
			t.Errorf("%s asks over IPv6 with a share of %.2f, want about half", d.Name, share)
		}
		if !d.Apple {
			continue
		}
		for n := range TodayTemp + 1 {
			day := now.AddDate(0, 0, n-pastDays).Format(time.DateOnly)
			days := perDay(t, db, now.Location(),
				`SELECT ts FROM query WHERE client_ip = '`+d.Temp(n).String()+`' AND device_id = ?`, id)
			if len(days) != 1 || days[day] == 0 {
				t.Errorf("%s uses temporary address %d on %v, want %s only", d.Name, n, days, day)
			}
		}
	}
}

func TestKnown(t *testing.T) {
	t.Parallel()
	w := newWorld(t, fewDevices)
	phone, guest := w.Phone(), w.Guest
	addAddr := func(addr netip.Addr) string {
		return `INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('` + addr.String() + `', 1, 1)`
	}
	dropToday := `DELETE FROM device_addr WHERE ip = '` + phone.Temp(TodayTemp).String() + `'`
	for name, c := range map[string]struct {
		stmts []string
		temp  int
		guest bool
	}{
		"fresh":            {nil, TodayTemp, false},
		"without today's":  {[]string{dropToday}, TodayTemp, false},
		"rotated":          {[]string{addAddr(phone.Temp(TodayTemp + 1)), addAddr(phone.Temp(TodayTemp + 2))}, TodayTemp + 2, false},
		"rotated, no 6th":  {[]string{dropToday, addAddr(phone.Temp(TodayTemp + 1))}, TodayTemp + 1, false},
		"guest by its MAC": {[]string{`INSERT INTO device (mac, name, first_seen, last_seen) VALUES ('` + guest.MAC + `', '', 1, 1)`}, TodayTemp, true},
		"guest by IPv4":    {[]string{addAddr(guest.V4)}, TodayTemp, true},
		"guest by IPv6":    {[]string{addAddr(guest.V6)}, TodayTemp, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), store.FileName)
			if err := Write(t.Context(), path, w, afternoon(t), testLists); err != nil {
				t.Fatal(err)
			}
			db := open(t, path)
			for _, stmt := range c.stmts {
				if _, err := db.ExecContext(t.Context(), stmt); err != nil {
					t.Fatal(err)
				}
			}
			temp, known, err := Known(t.Context(), path, w)
			if err != nil || temp != c.temp || known != c.guest {
				t.Errorf("Known = %d, %v, %v, want %d, %v", temp, known, err, c.temp, c.guest)
			}
		})
	}
}

func TestWrite_usedDatabase(t *testing.T) {
	now := afternoon(t)
	for name, stmt := range map[string]string{
		"backfilled": `INSERT INTO setting (key, value) VALUES ('behaviour_backfilled', '1')`,
		"device":     `INSERT INTO device (name, first_seen, last_seen) VALUES ('old', 1, 1)`,
		// Lists and a device are written by then: nothing of them may stay.
		"fails halfway": `CREATE TRIGGER stop BEFORE INSERT ON device_mac BEGIN SELECT RAISE(ABORT, 'stop'); END`,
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
					dump(t, db, `SELECT * FROM list`), dump(t, db, `SELECT * FROM setting ORDER BY key`))
			}
			before := state()
			if err := Write(t.Context(), path, newWorld(t, fewDevices), now, testLists); err == nil {
				t.Error("no error")
			}
			if after := state(); !slices.Equal(after, before) {
				t.Errorf("the database changed from %v to %v", before, after)
			}
		})
	}
}

// farAhead is a time for tests with the product's query log: it deletes what is old by the real clock.
func farAhead(t *testing.T) time.Time {
	t.Helper()
	return time.Date(2100, 6, 16, 15, 24, 10, 0, zurich(t))
}

// The product's own query log, given the seeded queries as events, writes the same rows and counters.
func TestWrite_likeTheQueryLog(t *testing.T) {
	t.Parallel()
	db := seeded(t, newWorld(t, fewDevices), farAhead(t))
	path := filepath.Join(t.TempDir(), store.FileName)
	logged := open(t, path)

	devices := map[netip.Addr]int64{}
	var events []event.Event
	func() {
		rows, err := db.QueryContext(t.Context(), `SELECT ts, device_id, client_ip, name, qtype, result, cached, rcode,
			coalesce(list_id, 0), rule, answer_ip, duration_ms FROM query ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var (
				e              event.Event
				ts, id, ms     int64
				client, answer string
			)
			if err := rows.Scan(&ts, &id, &client, &e.Name, &e.Qtype, &e.Result, &e.Cached, &e.Rcode, &e.ListID, &e.Rule,
				&answer, &ms); err != nil {
				t.Fatal(err)
			}
			e.Time, e.Duration = time.UnixMilli(ts), time.Duration(ms)*time.Millisecond
			e.Upstream = !e.Cached && e.Result == event.Allowed
			e.Client = netip.MustParseAddr(client)
			if answer != "" {
				e.Answer = netip.MustParseAddr(answer)
			}
			devices[e.Client] = id
			events = append(events, e)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}()
	for id := range fewDevices {
		if _, err := logged.ExecContext(t.Context(), `INSERT INTO device (id, first_seen, last_seen) VALUES (?, 1, 1)`,
			deviceID(id)); err != nil {
			t.Fatal(err)
		}
	}

	l := querylog.New(querylog.Options{
		DB: logged, Log: slog.New(slog.DiscardHandler), Buffer: len(events),
		Device: func(_ context.Context, ip netip.Addr, _ time.Time) (int64, error) { return devices[ip], nil },
	})
	for _, e := range events {
		l.Record(e)
	}
	run(t, "the query log", l.Run)
	// In parts, each with the hang guard to itself: all of them take long on a busy machine.
	written := 0
	for part := range slices.Chunk(events, 2000) {
		written += len(part)
		waittest.For(t, "the events to be written", func() bool {
			return count(t, logged, `SELECT count(*) FROM query`) >= int64(written)
		})
	}

	for _, query := range []string{
		`SELECT id, queries, blocked FROM device ORDER BY id`,
		`SELECT * FROM query ORDER BY id`,
		`SELECT * FROM query_hour ORDER BY hour, result, cached`,
		`SELECT * FROM device_hour ORDER BY hour, device_id`,
		`SELECT * FROM blocked_hour ORDER BY hour, name, result`,
		`SELECT * FROM stat_hour ORDER BY hour, kind, key`,
	} {
		if got, want := dump(t, db, query), dump(t, logged, query); !slices.Equal(got, want) {
			t.Errorf("%s: %d rows, not the %d of the product", query, len(got), len(want))
		}
	}
	// The product deletes the older ones by the real clock, so here it still has them.
	const slots = `SELECT * FROM stat_slot WHERE slot >= ? ORDER BY slot, kind, key`
	got, want := dump(t, db, slots, 0), dump(t, logged, slots, farAhead(t).Add(-slotRetention).UnixMilli())
	if len(got) == 0 || !slices.Equal(got, want) {
		t.Errorf("stat_slot: %d rows, not the %d of the product", len(got), len(want))
	}
}

// run runs f until the test ends.
func run(t *testing.T, what string, f func(context.Context)) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f(ctx) }()
	t.Cleanup(func() { cancel(); waittest.Done(t, what+" to stop", done) })
}

// engine runs the real engine on db until the test ends and returns it once it has read the query log.
func engine(t *testing.T, db *sql.DB, now time.Time) *behaviour.Engine {
	t.Helper()
	failed := make(firstLine, 1)
	log := slog.New(slog.NewTextHandler(failed, &slog.HandlerOptions{Level: slog.LevelError}))
	e := behaviour.New(behaviour.Options{
		DB: db, Log: log, Device: device.New(device.Options{DB: db, Log: log}).Resolve,
		OpenIncident: func(ctx context.Context, tx *sql.Tx, id int64, _, _ string, at time.Time) (incident int64, _ bool, err error) {
			err = tx.QueryRowContext(ctx, `INSERT INTO incident
				(device_id, indicator, kind, class, state, count, first_seen, last_seen)
				VALUES (?1, 'behaviour', 'behaviour', 'threat', 'open', 1, ?2, ?2) RETURNING id`, id, at.UnixMilli()).
				Scan(&incident)
			return incident, false, err
		},
		Digest:   func(context.Context, *sql.Tx, string, string) (int, error) { return 0, nil },
		Local:    []string{world.LocalDomain},
		Location: now.Location(),
		Now:      func() time.Time { return now },
	})
	run(t, "the engine", e.Run)
	// Without waittest's 30 s: this is computing, not waiting, and took up to 71 s in a gate on a busy machine. One that
	// hangs ends with go test's own timeout; one that fails is only logged, the engine runs on without it.
	for count(t, db, `SELECT count(*) FROM setting WHERE key = ?`, keyBackfilled) == 0 {
		select {
		case line := <-failed:
			t.Fatalf("the engine: %s", line)
		case <-time.After(20 * time.Millisecond):
		}
	}
	return e
}

// firstLine keeps the first line a log writes, for a buffer of one.
type firstLine chan string

func (f firstLine) Write(b []byte) (int, error) {
	select {
	case f <- string(b):
	default:
	}
	return len(b), nil
}

func registrable(t *testing.T, name string) string {
	t.Helper()
	domain, ok := behaviour.Registrable(name)
	if !ok {
		t.Fatalf("%s is under no domain", name)
	}
	return domain
}

// checkBackfill runs the engine on a seeded week and checks what it learned.
func checkBackfill(t *testing.T, w *world.World, now time.Time) {
	t.Helper()
	db := seeded(t, w, now)
	engine(t, db, now)

	if n := count(t, db, `SELECT count(*) FROM device WHERE learned_at IS NOT NULL`); n != int64(len(w.All())) {
		t.Errorf("%d devices learned, want %d", n, len(w.All()))
	}
	var habits []string
	for i, d := range w.All() {
		if d.Quiet {
			habits = append(habits, fmt.Sprintf("[%d beacon %s learned]", deviceID(i), registrable(t, d.CheckIn)))
		}
	}
	got := dump(t, db, `SELECT device_id, kind, subject, source FROM normal ORDER BY device_id, kind, subject`)
	if !slices.Equal(got, habits) {
		t.Errorf("habits filed: %v, want %v", got, habits)
	}
	if rows := dump(t, db, `SELECT * FROM signal`); len(rows) != 0 {
		t.Errorf("signals raised: %v", rows)
	}
	for i, d := range w.All() {
		fresh := perDay(t, db, now.Location(), `SELECT first_seen FROM device_domain WHERE device_id = ?`, deviceID(i))
		least, most, total := 0, 0, 0
		for back := 1; back <= pastDays; back++ {
			n := fresh[now.AddDate(0, 0, -back).Format(time.DateOnly)]
			if total += n; back == 1 || n < least {
				least = n
			}
			most = max(most, n)
		}
		if total != len(d.Domains()) {
			t.Errorf("%s met %d domains on the past days, want %d: %v", d.Name, total, len(d.Domains()), fresh)
		}
		if n := fresh[now.Format(time.DateOnly)]; n != 0 {
			t.Errorf("%s has %d new domains today, want none", d.Name, n)
		}
		for _, level := range []behaviour.Level{behaviour.Low, behaviour.Normal, behaviour.High} {
			if d.Quiet && level == behaviour.Low {
				continue // knowing its two or three domains from day one is too much news there
			}
			if quiet := most <= behaviour.For(level).QuietPerDay; quiet != d.Quiet {
				t.Errorf("%s: quiet = %v at level %s, want %v; new domains per day: %v", d.Name, quiet, level, d.Quiet, fresh)
			}
		}
		if limit := behaviour.For(behaviour.Normal).QuietPerDay; !d.Quiet && least <= limit {
			t.Errorf("%s is quiet on some day at the normal level: %v", d.Name, fresh)
		}
	}
}

func TestWrite_backfill(t *testing.T) {
	moments(t, func(t *testing.T, now time.Time) { checkBackfill(t, newWorld(t, fewDevices), now) })
}

// The kinds a small world lacks, a few at a time: the backfill of all takes long with the race detector on.
func TestWrite_backfillOfAllKinds(t *testing.T) {
	w := newWorld(t, allKinds)
	for part := range slices.Chunk(w.Devices[fewDevices:], 2) {
		some := *w
		some.Devices = part
		t.Run(string(part[0].Kind+" and "+part[1].Kind), func(t *testing.T) {
			t.Parallel()
			checkBackfill(t, &some, afternoon(t))
		})
	}
}

// The scenarios still stand out from the seeded week.
func TestWrite_scenarios(t *testing.T) {
	t.Parallel()
	now := afternoon(t)
	w := newWorld(t, fewDevices)
	db := seeded(t, w, now)
	e := engine(t, db, now)

	at := now
	ask := func(d *world.Device, name string, rcode int) {
		at = at.Add(time.Second)
		e.Record(event.Event{Time: at, Client: d.V4, Name: name, Qtype: dns.TypeA, Result: event.Allowed, Rcode: rcode})
	}
	ask(w.Sensor(), w.Scenarios.NewDestination, dns.RcodeSuccess)
	for _, name := range w.Scenarios.NXDomains {
		ask(w.Laptop(), name, dns.RcodeNameError)
	}
	for _, name := range w.Scenarios.LookupNames {
		ask(w.Laptop(), name, dns.RcodeSuccess)
	}
	waittest.For(t, "the signals", func() bool { return count(t, db, `SELECT count(*) FROM signal`) >= 3 })
	index := func(d *world.Device) int { return deviceID(slices.Index(w.All(), d)) }
	want := []string{
		fmt.Sprintf("[%d lookup_data %s]", index(w.Laptop()), w.Scenarios.LookupDomain),
		fmt.Sprintf("[%d new_destination %s]", index(w.Sensor()), registrable(t, w.Scenarios.NewDestination)),
		fmt.Sprintf("[%d nx_burst ]", index(w.Laptop())),
	}
	if got := dump(t, db, `SELECT device_id, kind, subject FROM signal ORDER BY kind`); !slices.Equal(got, want) {
		t.Errorf("signals %v, want %v", got, want)
	}
}

// What the seed says is usual makes the scenario stand out, and the day before it does not.
func TestWrite_domainBurst(t *testing.T) {
	t.Parallel()
	now := afternoon(t)
	w := newWorld(t, fewDevices)
	db := seeded(t, w, now)
	if n := count(t, db, `SELECT count(DISTINCT device_id) FROM device_peak`); n != int64(len(w.All())) {
		t.Errorf("%d devices have hours, want %d", n, len(w.All()))
	}
	e := engine(t, db, now)
	for i, name := range w.Scenarios.Burst {
		e.Record(event.Event{Time: now.Add(time.Duration(i) * 100 * time.Millisecond), Client: w.Phone().V4, Name: name,
			Qtype: dns.TypeA, Result: event.Allowed})
	}
	const grown = `SELECT count(*) FROM signal WHERE detail ->> 'count' = ?`
	waittest.For(t, "the whole burst", func() bool { return count(t, db, grown, len(w.Scenarios.Burst)) > 0 })
	want := []string{fmt.Sprintf("[%d domain_burst 1]", deviceID(slices.Index(w.All(), w.Phone())))}
	if got := dump(t, db, `SELECT device_id, kind, detail ->> 'usual' > 0 FROM signal`); !slices.Equal(got, want) {
		t.Errorf("signals %v, want %v", got, want)
	}
}

func TestWrite_livePath(t *testing.T) {
	t.Parallel()
	now := farAhead(t)
	w := newWorld(t, fewDevices)
	db := seeded(t, w, now)
	log := slog.New(slog.DiscardHandler)
	macs := map[netip.Addr]string{}
	for _, d := range w.All() {
		for _, addr := range append(d.Addrs(), d.Temp(TodayTemp), d.Temp(TodayTemp+1)) {
			if addr.IsValid() {
				macs[addr] = d.MAC
			}
		}
	}
	devices := device.New(device.Options{DB: db, Log: log, MAC: func(addr netip.Addr) (string, bool) {
		mac, ok := macs[addr]
		return mac, ok
	}})
	wantDevices := func() {
		t.Helper()
		if n := count(t, db, `SELECT count(*) FROM device`); n != int64(len(w.All())) {
			t.Errorf("%d devices, want the %d seeded ones", n, len(w.All()))
		}
	}
	// A profile holds before the device asks for the first time, also at an address nobody has seen.
	if _, err := db.ExecContext(t.Context(), `INSERT INTO policy (id, name) VALUES (2, 'Kids')`); err != nil {
		t.Fatal(err)
	}
	phone := w.Phone()
	if err := devices.SetPolicy(t.Context(), int64(deviceID(slices.Index(w.All(), phone))), 2); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []netip.Addr{phone.V4, phone.Temp(TodayTemp + 1)} {
		if got := devices.Policy(addr); got != 2 {
			t.Errorf("%s at %s has policy %d before its first question, want 2", phone.Name, addr, got)
		}
	}
	// The next temporary address is not in the database: the MAC tells whose it is.
	for i, d := range w.All() {
		for _, addr := range append(d.Addrs(), d.Temp(TodayTemp), d.Temp(TodayTemp+1)) {
			if !addr.IsValid() {
				continue
			}
			id, err := devices.Resolve(t.Context(), addr, now)
			if err != nil {
				t.Fatal(err)
			}
			if id != int64(deviceID(i)) {
				t.Errorf("%s at %s is device %d, want %d", d.Name, addr, id, deviceID(i))
			}
		}
	}
	wantDevices()

	l := querylog.New(querylog.Options{DB: db, Device: devices.Resolve, Log: log})
	const asked = "www.live.example"
	l.Record(event.Event{
		Time: now, Client: w.Sensor().V4, Name: asked, Qtype: dns.TypeA, Result: event.Allowed,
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

// manager is the product's lists on db. Its filter does not run, so nothing is downloaded.
func manager(t *testing.T, db *sql.DB) *lists.Manager {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	return lists.New(lists.Options{DB: db, Log: log, Filter: filter.New(filter.Options{
		Dir: t.TempDir(), Refresh: time.Hour, Client: http.DefaultClient, Log: log,
	})})
}

func TestWrite_lists(t *testing.T) {
	t.Parallel()
	db := seeded(t, newWorld(t, fewDevices), afternoon(t))
	added := open(t, filepath.Join(t.TempDir(), store.FileName))
	for _, n := range []lists.NewList{
		{URL: testLists.AdsURL, Class: filter.Nuisance}, {URL: testLists.ThreatURL, Class: filter.Threat},
		{URL: testLists.ResolversURL, Class: filter.Resolvers}, {URL: testLists.EnginesURL, Class: filter.Engines},
	} {
		n.Name = "Simulated " + string(n.Class)
		if _, err := manager(t, added).Add(t.Context(), n); err != nil {
			t.Fatal(err)
		}
	}
	for _, query := range []string{
		`SELECT * FROM list ORDER BY id`, `SELECT * FROM policy_list`, `SELECT * FROM setting WHERE key = 'last_list_id'`,
	} {
		if got, want := dump(t, db, query), dump(t, added, query); !slices.Equal(got, want) {
			t.Errorf("%s: %v, the product writes %v", query, got, want)
		}
	}

	m := manager(t, db)
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	all, err := m.Lists(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for url, class := range map[string]filter.Class{
		testLists.AdsURL: filter.Nuisance, testLists.ThreatURL: filter.Threat,
		testLists.ResolversURL: filter.Resolvers, testLists.EnginesURL: filter.Engines,
	} {
		i := slices.IndexFunc(all, func(l lists.List) bool { return l.URL == url })
		if i < 0 {
			t.Errorf("%s is missing", url)
			continue
		}
		if l := all[i]; l.Class != class || !l.Enabled || !l.UpdatedAt.IsZero() || l.Rules != 0 || l.CatalogID != "" {
			t.Errorf("%s: %+v, want it on, of class %s and never loaded", url, l, class)
		}
		if id := count(t, db, `SELECT id FROM list WHERE url = ?`, url); id != all[i].ID {
			t.Errorf("%s changed its id", url)
		}
	}
}

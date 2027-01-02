package device

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/ship/kit/waittest"
)

var (
	ip1 = netip.MustParseAddr("192.0.2.1")
	ip2 = netip.MustParseAddr("2001:db8::2")
	t0  = time.UnixMilli(1_800_000_000_000)
)

const (
	macA = "02:00:00:00:00:0a"
	macB = "02:00:00:00:00:0b"
)

type fixture struct {
	*Devices
	t    *testing.T
	db   *sql.DB
	macs map[netip.Addr]string // changed only between calls of Resolve
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{t: t, db: st.DB, macs: map[netip.Addr]string{}}
	f.Devices = New(Options{
		DB:  st.DB,
		MAC: func(ip netip.Addr) (string, bool) { m, ok := f.macs[ip]; return m, ok },
		Log: slog.New(slog.DiscardHandler),
	})
	return f
}

func (f *fixture) resolve(ip netip.Addr, at time.Time) int64 {
	f.t.Helper()
	id, err := f.Resolve(f.t.Context(), ip, at)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func query[T any](f *fixture, q string, args ...any) T {
	f.t.Helper()
	var v T
	if err := f.db.QueryRowContext(f.t.Context(), q, args...).Scan(&v); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	return v
}

func (f *fixture) wantDevices(want int) {
	f.t.Helper()
	if n := query[int](f, `SELECT count(*) FROM device`); n != want {
		f.t.Errorf("%d devices, want %d", n, want)
	}
}

func (f *fixture) wantMapped(ip netip.Addr, want int64) {
	f.t.Helper()
	if id := query[int64](f, `SELECT device_id FROM device_addr WHERE ip = ?`, ip.String()); id != want {
		f.t.Errorf("%s belongs to %d, want %d", ip, id, want)
	}
}

func TestSameMACIsOneDevice(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macA
	a, b := f.resolve(ip1, t0), f.resolve(ip2, t0)
	if a != b {
		t.Errorf("devices %d and %d, want one", a, b)
	}
	f.wantDevices(1)
	f.wantMapped(ip1, a)
	f.wantMapped(ip2, a)
}

func TestMACLearnedLater(t *testing.T) {
	f := newFixture(t)
	a, b := f.resolve(ip1, t0), f.resolve(ip2, t0)
	if a == b {
		t.Fatal("two addresses without a MAC are one device")
	}
	// No device has the MAC: the existing one gets it.
	f.macs[ip1] = macA
	if id := f.resolve(ip1, t0); id != a {
		t.Errorf("device = %d, want %d", id, a)
	}
	if mac := query[string](f, `SELECT mac FROM device WHERE id = ?`, a); mac != macA {
		t.Errorf("mac = %q", mac)
	}
	// One has it: the address moves there, and nothing is left of the other.
	f.macs[ip2] = macA
	if id := f.resolve(ip2, t0); id != a {
		t.Errorf("device = %d, want %d", id, a)
	}
	f.wantMapped(ip2, a)
	f.wantDevices(1)
}

// A known device under a new address is a second one until the neighbour table holds it.
func TestMergeWhenTheMACAppears(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1] = macA
	known := f.resolve(ip1, t0)
	ghost := f.resolve(ip2, t0.Add(time.Second))
	if known == ghost {
		t.Fatal("no second device")
	}
	f.exec(`UPDATE device SET queries = 10, blocked = 2, muted_until = 500 WHERE id = ?`, known)
	f.exec(`UPDATE device SET queries = 4, blocked = 3, first_seen = 7, muted_until = 900 WHERE id = ?`, ghost)
	f.exec(`INSERT INTO incident (id, device_id, indicator, class, state, count, first_seen, last_seen, notified_at) VALUES
		(1, ?1, 'both.example', 'threat', 'open', 5, 20, 30, NULL),
		(2, ?2, 'both.example', 'threat', 'open', 3, 10, 40, 40),
		(3, ?2, 'both.example', 'threat', 'resolved', 1, 1, 1, NULL),
		(4, ?2, 'new.example', 'threat', 'open', 1, 50, 50, NULL),
		(5, ?1, 'old.example', 'threat', 'open', 1, 60, 60, NULL)`, known, ghost)
	f.exec(`INSERT INTO channel (id, name, url_enc) VALUES (1, 'phone', x'00')`)
	f.exec(`INSERT INTO delivery (id, incident_id, kind, channel_id, title, body, state, created_at, next_at)
		VALUES (1, 2, 'incident', 1, '', '', 'pending', 1, 1)`)
	f.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms)
		VALUES (1, ?1, '', 'a.example', 1, 'allowed', 0, 0, 1), (1, ?2, '', 'b.example', 1, 'allowed', 0, 0, 1)`,
		known, ghost)
	f.exec(`INSERT INTO device_hour (hour, device_id, queries, blocked) VALUES
		(1, ?1, 5, 1), (1, ?2, 3, 2), (2, ?2, 4, 0), (3, ?1, 6, 6)`, known, ghost)

	f.macs[ip2] = macA
	if id := f.resolve(ip2, t0.Add(2*time.Second)); id != known {
		t.Errorf("device = %d, want %d", id, known)
	}
	f.wantDevices(1)
	f.wantMapped(ip2, known)
	for q, want := range map[string]int{
		`SELECT count(*) FROM device WHERE queries = 14 AND blocked = 5 AND first_seen = 7 AND muted_until = 900`: 1,
		`SELECT count(*) FROM incident`: 4,
		`SELECT count(*) FROM incident WHERE id = 1 AND count = 8 AND first_seen = 10 AND last_seen = 40
			AND notified_at = 40`: 1,
		`SELECT incident_id FROM delivery WHERE state = 'pending'`:             1,
		`SELECT count(DISTINCT device_id) FROM incident`:                       1,
		`SELECT count(*) FROM query WHERE device_id = (SELECT id FROM device)`: 2,
	} {
		if got := query[int](f, q); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}

	if got, want := query[string](f, `SELECT group_concat(concat_ws(' ', hour, device_id, queries, blocked), ', '
		ORDER BY hour, device_id) FROM device_hour`), fmt.Sprintf("1 %[1]d 8 3, 2 %[1]d 4 0, 3 %[1]d 6 6", known); got != want {
		t.Errorf("hours = %s, want %s", got, want)
	}

	// The next new device gets neither the id of the merged one, the highest, nor its address.
	if id := f.resolve(netip.MustParseAddr("192.0.2.3"), t0); id <= ghost {
		t.Errorf("a stranger is device %d, %d was merged", id, ghost)
	}
	if id := f.resolve(ip2, t0.Add(2*time.Second)); id != known {
		t.Errorf("after a stranger came: device = %d, want %d", id, known)
	}
}

// A late request or an open page still means the merged device by its id.
func TestSeveralMACs_mergedIDIsNotGivenAgain(t *testing.T) {
	f := newFixture(t)
	to, from := f.resolve(ip1, t0), f.resolve(ip2, t0) // the highest id: SQLite alone would give it again
	f.merge(from, to, JoinedOwner)
	if id := f.resolve(netip.MustParseAddr("192.0.2.3"), t0); id <= from {
		t.Errorf("the next new device is %d, %d was merged", id, from)
	}
}

func TestMergeKeepsTheBehaviour(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1] = macA
	known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
	f.exec(`UPDATE device SET learned_at = 900, active_days = 3, last_active_day = 20270110 WHERE id = ?`, known)
	f.exec(`UPDATE device SET learned_at = 800, active_days = 5, last_active_day = 20270109 WHERE id = ?`, ghost)
	f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries) VALUES
		(?1, 'both.example', 20, 30, 5), (?2, 'both.example', 10, 40, 3),
		(?1, 'old.example', 1, 2, 1), (?2, 'new.example', 3, 4, 2)`, known, ghost)
	f.exec(`INSERT INTO device_peak (device_id, hour, domains) VALUES
		(?1, 1, 5), (?1, 2, 5), (?2, 2, 7), (?2, 3, 1)`, known, ghost)
	f.exec(`INSERT INTO incident (id, device_id, indicator, class, kind, state, count, first_seen, last_seen) VALUES
		(1, ?1, 'behaviour', 'threat', 'behaviour', 'open', 2, 20, 30),
		(2, ?2, 'behaviour', 'threat', 'behaviour', 'open', 3, 10, 40),
		(3, ?2, 'behaviour', 'threat', 'behaviour', 'resolved', 1, 1, 1)`, known, ghost)
	f.exec(`INSERT INTO signal (id, device_id, kind, subject, state, count, first_seen, last_seen, incident_id) VALUES
		(1, ?1, 'beacon', 'both.example', 'open', 5, 20, 30, NULL),
		(2, ?2, 'beacon', 'both.example', 'open', 3, 10, 40, NULL),
		(3, ?2, 'beacon', 'both.example', 'dismissed', 1, 1, 1, NULL),
		(4, ?2, 'new_destination', 'both.example', 'open', 1, 1, 1, NULL),
		(5, ?1, 'beacon', 'c2.example', 'escalated', 1, 1, 1, 1),
		(6, ?2, 'beacon', 'c2.example', 'escalated', 1, 1, 1, 2),
		(7, ?2, 'nx_burst', '', 'escalated', 1, 1, 1, 3)`, known, ghost)
	f.exec(`INSERT INTO normal (id, device_id, kind, subject, source, created_at, last_seen) VALUES
		(1, ?1, 'beacon', 'a.example', 'learned', 20, 30), (2, ?2, 'beacon', 'a.example', 'owner', 10, 40),
		(3, ?1, 'beacon', 'b.example', 'owner', 10, 40), (4, ?2, 'beacon', 'b.example', 'learned', 20, 30),
		(5, ?1, 'beacon', 'c.example', 'learned', 1, 1), (6, ?2, 'beacon', 'c.example', 'learned', 1, 1),
		(7, ?2, 'nx_burst', '', 'learned', 5, 6)`, known, ghost)

	f.macs[ip2] = macA
	if id := f.resolve(ip2, t0); id != known {
		t.Fatalf("device = %d, want %d", id, known)
	}
	f.wantDevices(1)
	// Nothing is left without its device: the foreign keys cascade.
	for q, want := range map[string]string{
		`SELECT concat_ws(' ', learned_at, active_days, last_active_day) FROM device`: "800 5 20270110",
		`SELECT group_concat(concat_ws(' ', domain, first_seen, last_seen, queries), ', ' ORDER BY domain)
			FROM device_domain`: "both.example 10 40 8, new.example 3 4 2, old.example 1 2 1",
		`SELECT group_concat(concat_ws(' ', hour, domains), ', ' ORDER BY hour) FROM device_peak`: "1 5, 2 7, 3 1",
		`SELECT group_concat(concat_ws(' ', id, state, count, first_seen, last_seen), ', ' ORDER BY id)
			FROM incident`: "1 open 5 10 40, 3 resolved 1 1 1",
		`SELECT group_concat(concat_ws(' ', id, state, count, first_seen, last_seen, incident_id), ', ' ORDER BY id)
			FROM signal`: "1 open 8 10 40, 3 dismissed 1 1 1, 4 open 1 1 1, 5 escalated 1 1 1 1, " +
			"6 escalated 1 1 1 1, 7 escalated 1 1 1 3",
		`SELECT group_concat(concat_ws(' ', id, source, created_at, last_seen), ', ' ORDER BY id)
			FROM normal`: "1 owner 10 40, 3 owner 10 40, 5 learned 1 1, 7 learned 5 6",
	} {
		if got := query[string](f, q); got != want {
			t.Errorf("%s\n got %s\nwant %s", q, got, want)
		}
	}
}

func TestMergeKeepsTheGuess(t *testing.T) {
	for _, tc := range []struct{ name, known, ghost, wanted string }{
		{"both have one", "tv", "phone", "tv"},
		{"only the ghost", "", "phone", "phone"},
		{"only the known", "tv", "", "tv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			f.exec(`INSERT INTO device_guess (device_id, kind, asked_at) VALUES (?, ?, 1), (?, ?, 1)`,
				known, tc.known, ghost, tc.ghost)
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			if got := query[string](f, `SELECT group_concat(device_id || kind) FROM device_guess`); got !=
				strconv.FormatInt(known, 10)+tc.wanted {
				t.Errorf("guess = %s, want %s", got, tc.wanted)
			}
		})
	}
}

func TestMergeKeepsTheLearningState(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		known, ghost, wanted any // learned_at, last_active_day the same
	}{
		{"both learning", nil, nil, "- -"},
		{"known learned", 5, nil, "5 5"},
		{"ghost learned", nil, 5, "5 5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			f.exec(`UPDATE device SET learned_at = ?1, last_active_day = ?1 WHERE id = ?2`, tc.known, known)
			f.exec(`UPDATE device SET learned_at = ?1, last_active_day = ?1 WHERE id = ?2`, tc.ghost, ghost)
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			if got := query[string](f, `SELECT coalesce(learned_at, '-') || ' ' || coalesce(last_active_day, '-')
				FROM device`); got != tc.wanted {
				t.Errorf("learned_at, last_active_day = %s, want %s", got, tc.wanted)
			}
		})
	}
}

func TestMergeOfWhatWasLearned(t *testing.T) {
	// Of the known device the row 1; of the other 2 and 3 learned, 4 the owner's.
	for _, tc := range []struct {
		name         string
		known, ghost any // learned_at
		want         string
	}{
		{"into a device done with learning", 5, nil, "1 beacon a.example 1, 4 nx_burst  9"},
		{"both learning", nil, nil, "1 beacon a.example 9, 3 lookup_data b.example 9, 4 nx_burst  9"},
		{"both done", 5, 6, "1 beacon a.example 9, 3 lookup_data b.example 9, 4 nx_burst  9"},
		{"from a device done with learning", nil, 5, "1 beacon a.example 9, 3 lookup_data b.example 9, 4 nx_burst  9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			f.exec(`UPDATE device SET learned_at = ? WHERE id = ?`, tc.known, known)
			f.exec(`UPDATE device SET learned_at = ? WHERE id = ?`, tc.ghost, ghost)
			f.exec(`INSERT INTO normal (id, device_id, kind, subject, source, created_at, last_seen) VALUES
				(1, ?1, 'beacon', 'a.example', 'learned', 1, 1), (2, ?2, 'beacon', 'a.example', 'learned', 9, 9),
				(3, ?2, 'lookup_data', 'b.example', 'learned', 9, 9), (4, ?2, 'nx_burst', '', 'owner', 9, 9)`, known, ghost)
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			if got := query[string](f, `SELECT group_concat(concat_ws(' ', id, kind, subject, last_seen), ', ' ORDER BY id)
				FROM normal`); got != tc.want {
				t.Errorf("normal = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMergeKeepsTheDigest(t *testing.T) {
	for _, tc := range []struct {
		name         string
		known, ghost any // digested_at
		want         string
	}{
		{"neither", nil, nil, "-"},
		{"known", 5, nil, "5"},
		{"ghost", nil, 5, "5"},
		{"known later", 7, 5, "7"},
		{"ghost later", 5, 7, "7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			f.exec(`INSERT INTO signal (device_id, kind, subject, state, count, first_seen, last_seen, digested_at) VALUES
				(?1, 'beacon', 'both.example', 'open', 1, 1, 1, ?3),
				(?2, 'beacon', 'both.example', 'open', 1, 1, 1, ?4)`, known, ghost, tc.known, tc.ghost)
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			if got := query[string](f, `SELECT group_concat(coalesce(digested_at, '-'), ', ') FROM signal`); got != tc.want {
				t.Errorf("digested_at = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMergeKeepsTheVerdict(t *testing.T) {
	type row struct{ damped, counted, verdict, at any }
	waiting := row{0, nil, nil, nil}
	for _, tc := range []struct {
		name         string
		known, ghost row
		want         string // damped, counted_at, verdict, verdict_at
	}{
		{"both waiting", waiting, waiting, "0 - - -"},
		{"known waiting", waiting, row{0, 7, "unclear", 7}, "0 7 unclear 7"},
		{"ghost waiting", row{0, 7, nil, nil}, waiting, "0 7 - -"},
		{"known damped", row{1, 5, "likely_harmless", 5}, row{0, 7, "unclear", 7}, "0 5 likely_harmless 5"},
		{"ghost damped", row{0, 7, nil, nil}, row{1, 5, "likely_harmless", 5}, "0 5 likely_harmless 5"},
		{"known damped, ghost waiting", row{1, 5, "likely_harmless", 5}, waiting, "1 5 likely_harmless 5"},
		{"known waiting, ghost damped", waiting, row{1, 5, "likely_harmless", 5}, "1 5 likely_harmless 5"},
		{"both damped", row{1, 7, "likely_harmless", 7}, row{1, 5, "likely_harmless", 5}, "1 5 likely_harmless 7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			for id, r := range map[int64]row{known: tc.known, ghost: tc.ghost} {
				f.exec(`INSERT INTO signal (device_id, kind, subject, state, count, first_seen, last_seen, damped, counted_at,
					verdict, verdict_at) VALUES (?, 'beacon', 'both.example', 'open', 1, 1, 1, ?, ?, ?, ?)`,
					id, r.damped, r.counted, r.verdict, r.at)
			}
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			if got := query[string](f, `SELECT group_concat(concat_ws(' ', damped, coalesce(counted_at, '-'),
				coalesce(verdict, '-'), coalesce(verdict_at, '-')), ', ') FROM signal`); got != tc.want {
				t.Errorf("signal = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMergeKeepsTheExplanation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		known, ghost any
		want         string
	}{
		{"neither", nil, nil, "-"},
		{"known", "a", nil, "a"},
		{"ghost", nil, "b", "b"},
		{"both", "a", "b", "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			f.exec(`INSERT INTO incident (device_id, indicator, class, kind, state, count, first_seen, last_seen, explanation)
				VALUES (?1, 'behaviour', 'threat', 'behaviour', 'open', 1, 1, 1, ?3),
				(?2, 'behaviour', 'threat', 'behaviour', 'open', 1, 1, 1, ?4)`, known, ghost, tc.known, tc.ghost)
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			if got := query[string](f, `SELECT group_concat(coalesce(explanation, '-'), ', ') FROM incident`); got != tc.want {
				t.Errorf("explanation = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMergeKeepsWhatPassedAPause(t *testing.T) {
	type side struct {
		passedAt, notifiedAt any
		notifiedPassed       int
	}
	for _, tc := range []struct {
		name         string
		known, ghost side
		want         string // passed_at, notified_at, notified_passed
	}{
		{"neither", side{nil, nil, 0}, side{nil, nil, 0}, "- - 0"},
		{"only known", side{10, 20, 1}, side{nil, nil, 0}, "10 20 1"},
		{"only ghost", side{nil, nil, 0}, side{10, 20, 1}, "10 20 1"},
		{"known passed later, ghost told later", side{30, 20, 0}, side{10, 40, 1}, "30 40 1"},
		{"ghost passed later, known told later", side{10, 40, 1}, side{30, 20, 0}, "30 40 1"},
		{"known told later that it is blocked", side{10, 40, 0}, side{30, 20, 1}, "30 40 0"},
		{"ghost told later that it is blocked", side{30, 20, 1}, side{10, 40, 0}, "30 40 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			for id, s := range map[int64]side{known: tc.known, ghost: tc.ghost} {
				f.exec(`INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen,
					passed_at, notified_at, notified_passed) VALUES (?, 'bad.example', 'threat', 'open', 1, 1, 1, ?, ?, ?)`,
					id, s.passedAt, s.notifiedAt, s.notifiedPassed)
			}
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			if got := query[string](f, `SELECT group_concat(coalesce(passed_at, '-') || ' ' || coalesce(notified_at, '-')
				|| ' ' || notified_passed, ', ') FROM incident`); got != tc.want {
				t.Errorf("incident = %s, want %s", got, tc.want)
			}
		})
	}
}

// A notification that waits for the device's window still goes out after a merge, in the window of the later message.
func TestMergeKeepsHeldNotifications(t *testing.T) {
	type side struct {
		held, notifiedAt any
		notifiedPassed   int
	}
	for _, tc := range []struct {
		name         string
		known, ghost side
		incidents    string // held, of the shared one, then of the known's and the ghost's own
		device       string // threat_notified_at, threat_notified_passed
	}{
		{"neither", side{0, nil, 0}, side{0, nil, 0}, "0 0 0", "- 0"},
		{"known", side{1, 20, 1}, side{0, nil, 0}, "1 1 0", "20 1"},
		{"ghost", side{0, nil, 0}, side{1, 20, 1}, "1 0 1", "20 1"},
		{"both, known told later", side{1, 40, 0}, side{1, 20, 1}, "1 1 1", "40 0"},
		{"both, ghost told later", side{1, 20, 1}, side{1, 40, 0}, "1 1 1", "40 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1], f.macs[ip2] = macA, macB
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			for _, d := range []struct {
				id  int64
				own string
				side
			}{{known, "b.example", tc.known}, {ghost, "c.example", tc.ghost}} {
				f.exec(`UPDATE device SET threat_notified_at = ?, threat_notified_passed = ? WHERE id = ?`,
					d.notifiedAt, d.notifiedPassed, d.id)
				f.exec(`INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen, held)
					VALUES (?1, 'a.example', 'threat', 'open', 1, 1, 1, ?3), (?1, ?2, 'threat', 'open', 1, 1, 1, ?3)`,
					d.id, d.own, d.held)
			}
			f.merge(ghost, known, JoinedOwner)
			if got := query[string](f, `SELECT group_concat(held, ' ' ORDER BY indicator) FROM incident WHERE device_id = ?`,
				known); got != tc.incidents {
				t.Errorf("held = %s, want %s", got, tc.incidents)
			}
			if got := query[string](f, `SELECT coalesce(threat_notified_at, '-') || ' ' || threat_notified_passed
				FROM device WHERE id = ?`, known); got != tc.device {
				t.Errorf("device = %s, want %s", got, tc.device)
			}
		})
	}
}

// What was told in one message with others still points to the incident that has the deliveries.
func TestMergeKeepsBundles(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macB
	known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
	f.exec(`INSERT INTO incident (id, device_id, indicator, class, state, count, first_seen, last_seen, notified_at,
			notified_with) VALUES
		(1, ?1, 'newest.example', 'threat', 'open', 1, 1, 1, 10, NULL),
		(2, ?1, 'shared.example', 'threat', 'open', 1, 1, 1, 10, 1),
		(3, ?1, 'later.example', 'threat', 'open', 1, 1, 1, 30, NULL),
		(4, ?2, 'newest.example', 'threat', 'open', 1, 1, 1, 20, NULL),
		(5, ?2, 'shared.example', 'threat', 'open', 1, 1, 1, 20, 4),
		(6, ?2, 'later.example', 'threat', 'open', 1, 1, 1, 20, 4),
		(7, ?2, 'own.example', 'threat', 'open', 1, 1, 1, 20, 4)`, known, ghost)
	f.merge(ghost, known, JoinedOwner)
	const want = "1 20 -, 2 20 1, 3 30 -, 7 20 1"
	if got := query[string](f, `SELECT group_concat(id || ' ' || notified_at || ' ' || coalesce(notified_with, '-'), ', '
		ORDER BY id) FROM incident`); got != want {
		t.Errorf("incidents = %s, want %s", got, want)
	}
}

func TestMergedIsTold(t *testing.T) {
	f := newFixture(t)
	var told [][2]int64
	f.opt.Merged = func(from, to int64) {
		told = append(told, [2]int64{from, to})
		// Another connection sees only what is committed.
		if n := query[int](f, `SELECT count(*) FROM device WHERE id = ?`, from); n != 0 {
			t.Error("told before the commit")
		}
	}
	f.macs[ip1] = macA
	known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
	f.resolve(ip2, t0.Add(stampEvery))
	if len(told) != 0 {
		t.Fatalf("told %v without a merge", told)
	}
	f.macs[ip2] = macA
	f.resolve(ip2, t0)
	f.resolve(ip2, t0)
	if len(told) != 1 || told[0] != [2]int64{ghost, known} {
		t.Errorf("told %v, want once %d into %d", told, ghost, known)
	}
}

func TestMergeKeepsTheKind(t *testing.T) {
	for _, tc := range []struct {
		name                string
		known, ghost        string
		knownAt, ghostAt    any // kind_at
		wantKind, wantStamp string
	}{
		{"neither", "", "", nil, nil, "", "-"},
		{"known", "tv", "", 5, nil, "tv", "5"},
		{"ghost", "", "phone", nil, 7, "phone", "7"},
		{"both", "tv", "phone", 5, 7, "tv", "5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			f.exec(`UPDATE device SET kind = ?, kind_at = ? WHERE id = ?`, tc.known, tc.knownAt, known)
			f.exec(`UPDATE device SET kind = ?, kind_at = ? WHERE id = ?`, tc.ghost, tc.ghostAt, ghost)
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			if got, want := query[string](f, `SELECT kind || ' ' || coalesce(kind_at, '-') FROM device`),
				tc.wantKind+" "+tc.wantStamp; got != want {
				t.Errorf("kind, kind_at = %q, want %q", got, want)
			}
		})
	}
}

func TestMergeKeepsTheOwnersName(t *testing.T) {
	const looked, owners = false, true
	for _, tc := range []struct {
		name                string
		known, ghost        string
		knownBy, ghostBy    bool
		knownAuto           string // an owner's name stands for it
		wantName, wantOwner string
		wantAuto            string
	}{
		{"neither", "a", "b", looked, looked, "", "a", "0", ""},
		{"known", "a", "b", owners, looked, "k", "a", "1", "k"},
		{"known without an automatic one", "a", "b", owners, looked, "", "a", "1", "b"},
		{"ghost", "a", "b", looked, owners, "", "b", "1", "a"},
		{"ghost, the known one nameless", "", "b", looked, owners, "", "b", "1", "g"},
		{"both", "a", "b", owners, owners, "k", "a", "1", "k"},
		{"both, one without an automatic one", "a", "b", owners, owners, "", "a", "1", "g"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			f.exec(`UPDATE device SET name = ?, name_owner = ?, auto_name = ? WHERE id = ?`,
				tc.known, tc.knownBy, tc.knownAuto, known)
			f.exec(`UPDATE device SET name = ?1, name_owner = ?2, auto_name = iif(?2, 'g', '') WHERE id = ?3`,
				tc.ghost, tc.ghostBy, ghost)
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			if got, want := query[string](f, `SELECT name || ' ' || name_owner || ' ' || auto_name FROM device`),
				tc.wantName+" "+tc.wantOwner+" "+tc.wantAuto; got != want {
				t.Errorf("name, name_owner, auto_name = %q, want %q", got, want)
			}
		})
	}
}

func TestNoMergeWhileAnAddressIsLeft(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1] = macA
	f.resolve(ip1, t0)
	other := f.resolve(ip2, t0)
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.0.2.3', ?, 1)`, other)
	f.macs[ip2] = macA
	f.resolve(ip2, t0)
	f.wantDevices(2)
	f.wantMapped(netip.MustParseAddr("192.0.2.3"), other)
}

// A device with a MAC of its own is another one, not a ghost.
func TestNoMergeOfADeviceWithAMAC(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macB
	f.resolve(ip1, t0)
	f.resolve(ip2, t0)
	f.macs[ip2] = macA
	f.resolve(ip2, t0)
	f.wantDevices(2)
}

func TestMACUnknownLaterKeepsMapping(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1] = macA
	id := f.resolve(ip1, t0)
	delete(f.macs, ip1)
	if got := f.resolve(ip1, t0); got != id {
		t.Errorf("cached: device = %d, want %d", got, id)
	}
	f.Forget(id)
	if got := f.resolve(ip1, t0); got != id {
		t.Errorf("from the database: device = %d, want %d", got, id)
	}
	if mac := query[string](f, `SELECT mac FROM device WHERE id = ?`, id); mac != macA {
		t.Errorf("mac = %q", mac)
	}
	f.wantDevices(1)
}

func TestAddressGoesToAnotherMAC(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1] = macA
	a := f.resolve(ip1, t0)
	f.macs[ip1] = macB
	b := f.resolve(ip1, t0)
	if a == b {
		t.Fatal("another MAC is the same device")
	}
	f.wantMapped(ip1, b)
	if mac := query[string](f, `SELECT mac FROM device WHERE id = ?`, a); mac != macA {
		t.Errorf("mac of the old device = %q", mac)
	}
}

func (f *fixture) merge(from, to int64, joined string) {
	f.t.Helper()
	if err := f.Merge(f.t.Context(), from, to, joined); err != nil {
		f.t.Fatal(err)
	}
}

// wantMACs wants the MAC a device is shown with, then all of them with how they came to it, in their order.
func (f *fixture) wantMACs(device int64, want string) {
	f.t.Helper()
	if got := query[string](f, `SELECT coalesce(d.mac, '-') || ': ' || coalesce((SELECT
		group_concat(mac || ' ' || joined, ', ' ORDER BY mac) FROM device_mac WHERE device_id = d.id), '')
		FROM device d WHERE d.id = ?`, device); got != want {
		f.t.Errorf("MACs = %s, want %s", got, want)
	}
}

func TestSeveralMACs(t *testing.T) {
	f := newPolicyFixture(t)
	var told [][2]int64
	f.opt.Merged = func(from, to int64) {
		told = append(told, [2]int64{from, to})
		// Another connection sees only what is committed.
		if n := query[int](f, `SELECT count(*) FROM device WHERE id = ?`, from); n != 0 {
			t.Error("told before the commit")
		}
	}
	f.macs[ip1], f.macs[ip2] = macA, macB
	from, to := f.resolve(ip1, t0.Add(time.Second)), f.resolve(ip2, t0)
	f.setPolicy(to, kids)
	f.exec(`INSERT INTO device_claim (device_id, source, claim, seen_at) VALUES (?1, 'ptr', 'both', 9),
		(?2, 'ptr', 'both', 5), (?1, 'announced', 'both', 3), (?1, 'ptr', 'new', 1)`, from, to)
	third := f.resolve(netip.MustParseAddr("192.0.2.3"), t0)
	f.exec(`UPDATE device SET same_as = ? WHERE id IN (?, ?)`, from, to, third)

	f.merge(from, to, JoinedOwner)
	if !slices.Equal(told, [][2]int64{{from, to}}) {
		t.Errorf("told %v, want once %d into %d", told, from, to)
	}
	f.wantDevices(2)
	f.wantMapped(ip1, to)
	f.wantMapped(ip2, to)
	f.wantMACs(to, macA+": "+macA+" owner, "+macB+" seen") // seen last
	if got := query[string](f, `SELECT group_concat(concat_ws(' ', device_id, source, claim, seen_at), ', '
		ORDER BY claim, source) FROM device_claim`); got !=
		fmt.Sprintf("%[1]d announced both 3, %[1]d ptr both 9, %[1]d ptr new 1", to) {
		t.Errorf("claims = %s", got)
	}
	if got := query[string](f, `SELECT group_concat(id || ' ' || coalesce(same_as, '-'), ', ' ORDER BY id) FROM device`); got !=
		fmt.Sprintf("%d -, %d %d", to, third, to) {
		t.Errorf("same_as = %s", got)
	}

	other := netip.MustParseAddr("192.0.2.50")
	for _, f := range []*fixture{f, f.reloaded()} {
		for _, mac := range []string{macA, macB} {
			f.macs[other] = mac
			for _, ip := range []netip.Addr{ip1, ip2, other} {
				f.wantPolicy(ip, kids)
				if id := f.resolve(ip, t0); id != to {
					t.Errorf("%s: device = %d, want %d", ip, id, to)
				}
			}
		}
	}
	f.wantDevices(2)
	f.wantMACs(to, macA+": "+macA+" owner, "+macB+" seen") // an older event changes nothing
}

// The MAC a device is shown with is the one it was last seen under, from the cache too.
func TestSeveralMACs_lastSeen(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macB
	from, id := f.resolve(ip1, t0), f.resolve(ip2, t0.Add(time.Second))
	f.merge(from, id, JoinedName)
	both := macA + " name, " + macB + " seen"
	f.wantMACs(id, macB+": "+both)
	f.resolve(ip1, t0)
	f.resolve(ip2, t0)
	for i, tc := range []struct {
		ip  netip.Addr
		mac string
	}{{ip1, macA}, {ip2, macB}, {ip1, macA}} {
		at := t0.Add(time.Duration(i+1) * stampEvery)
		f.resolve(tc.ip, at)
		f.wantMACs(id, tc.mac+": "+both)
		if got := query[int64](f, `SELECT last_seen FROM device_mac WHERE mac = ?`, tc.mac); got != at.UnixMilli() {
			t.Errorf("%s last seen = %d, want %d", tc.mac, got, at.UnixMilli())
		}
	}
	f.resolve(ip2, t0) // late
	f.wantMACs(id, macA+": "+both)

	// One address under both MACs in turn: the cache answers for the one it was asked with only.
	f.macs[ip1] = macB
	f.resolve(ip1, t0.Add(4*stampEvery))
	f.wantMACs(id, macB+": "+both)
	f.wantDevices(1)
}

// A new MAC under an address another device still holds: a new lease, or the same device with a new private MAC. Which
// of the two it is, the MAC does not say.
func TestSeveralMACs_newOneTakesTheAddress(t *testing.T) {
	const macC = "02:00:00:00:00:0c"
	f := newPolicyFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macB
	from, old := f.resolve(ip1, t0), f.resolve(ip2, t0)
	f.merge(from, old, JoinedOwner)
	f.setPolicy(old, kids)

	f.macs[ip1] = macC
	id := f.resolve(ip1, t0.Add(time.Second))
	if id == old {
		t.Fatal("an unknown MAC is the known device")
	}
	f.wantDevices(2)
	f.wantMapped(ip1, id)
	f.wantMapped(ip2, old)
	f.wantMACs(id, macC+": "+macC+" seen")
	f.wantPolicy(ip1, filter.DefaultPolicy)
	f.wantPolicy(ip2, kids)

	// Back again under one of its own.
	f.macs[ip1] = macA
	if got := f.resolve(ip1, t0.Add(2*time.Second)); got != old {
		t.Errorf("device = %d, want %d", got, old)
	}
	f.wantDevices(2)
}

func TestSeveralMACs_mergeRefuses(t *testing.T) {
	f := newFixture(t)
	f.opt.Merged = func(from, to int64) { t.Errorf("told of %d into %d", from, to) }
	id := f.resolve(ip1, t0)
	for _, tc := range []struct {
		from, to int64
		want     error
	}{{id, id, ErrInvalid}, {99, id, ErrNotFound}, {id, 99, ErrNotFound}, {98, 99, ErrNotFound}} {
		if err := f.Merge(t.Context(), tc.from, tc.to, JoinedOwner); !errors.Is(err, tc.want) {
			t.Errorf("%d into %d: %v, want %v", tc.from, tc.to, err, tc.want)
		}
	}
	f.wantDevices(1)
	f.wantMapped(ip1, id)
}

// A restored device that has not asked yet is first seen when the other one was.
func TestSeveralMACs_mergeIntoNeverSeen(t *testing.T) {
	f := newFixture(t)
	f.exec(`INSERT INTO device (id, first_seen, last_seen) VALUES (1, 0, 0)`)
	f.macs[ip1] = macA
	f.merge(f.resolve(ip1, t0), 1, JoinedOwner)
	if first := query[int64](f, `SELECT first_seen FROM device`); first != t0.UnixMilli() {
		t.Errorf("first seen = %d, want %d", first, t0.UnixMilli())
	}
	f.wantMACs(1, macA+": "+macA+" owner")
}

func TestConcurrentResolve(t *testing.T) {
	f := newFixture(t)
	ids := make([]int64, 16)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			id, err := f.Resolve(t.Context(), ip1, t0)
			if err != nil {
				t.Error(err)
			}
			ids[i] = id
		})
	}
	wg.Wait()
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("ids = %v", ids)
		}
	}
	f.wantDevices(1)
}

func TestStamp(t *testing.T) {
	f := newFixture(t)
	id := f.resolve(ip1, t0)
	for _, tc := range []struct{ after, want time.Duration }{
		{stampEvery - time.Second, 0}, // too early for a write
		{stampEvery, stampEvery},
		{-time.Hour, stampEvery}, // never back
	} {
		f.resolve(ip1, t0.Add(tc.after))
		want := t0.Add(tc.want).UnixMilli()
		if got := query[int64](f, `SELECT last_seen FROM device WHERE id = ?`, id); got != want {
			t.Errorf("after %s: device last_seen = %d, want %d", tc.after, got, want)
		}
		if got := query[int64](f, `SELECT last_seen FROM device_addr WHERE ip = ?`, ip1.String()); got != want {
			t.Errorf("after %s: address last_seen = %d, want %d", tc.after, got, want)
		}
	}
}

func TestDeletedDevice(t *testing.T) {
	t.Run("found by the stamp", func(t *testing.T) {
		f := newFixture(t)
		id := f.resolve(ip1, t0)
		f.exec(`DELETE FROM device WHERE id = ?`, id)
		f.wantMapped(ip1, f.resolve(ip1, t0.Add(stampEvery)))
	})
	t.Run("forgotten", func(t *testing.T) {
		f := newFixture(t)
		id := f.resolve(ip1, t0)
		f.exec(`DELETE FROM device WHERE id = ?`, id)
		f.Forget(id)
		f.wantMapped(ip1, f.resolve(ip1, t0))
	})
	t.Run("id reused", func(t *testing.T) {
		f := newFixture(t)
		old := f.resolve(ip1, t0)
		f.exec(`DELETE FROM device WHERE id = ?`, old)
		id := f.resolve(ip2, t0)
		if id != old {
			t.Fatalf("id %d not reused, got %d", old, id)
		}
		if got := f.resolve(ip1, t0); got == id {
			t.Error("the deleted device's address became the new device's")
		}
	})
}

func TestRemove(t *testing.T) {
	f := newPolicyFixture(t)
	var told []int64
	f.opt.Removed = func(id int64) {
		told = append(told, id)
		// Another connection sees only what is committed.
		if n := query[int](f, `SELECT count(*) FROM device WHERE id = ?`, id); n != 0 {
			t.Error("told before the commit")
		}
	}
	f.macs[ip1] = macA
	other, id := f.resolve(ip2, t0), f.resolve(ip1, t0) // the highest id: SQLite alone would give it again
	f.setPolicy(id, kids)
	f.exec(`UPDATE device SET learned_at = 5, name = 'tv', name_owner = 1`)
	f.exec(`INSERT INTO channel (id, name, url_enc) VALUES (1, 'phone', x'00')`)
	f.exec(`INSERT INTO neighbour (mac, ip, first_seen, last_seen) VALUES (?, '192.0.2.1', 1, 9), (?, '192.0.2.2', 1, 9)`,
		macA, macB)
	defer func() {
		// It has asked until now: only from here on may it count as one that does not.
		if n := query[int64](f, `SELECT first_seen FROM neighbour WHERE mac = ?`, macA); n != 9 {
			t.Errorf("the removed device's neighbour is there since %d, want 9", n)
		}
		if n := query[int64](f, `SELECT first_seen FROM neighbour WHERE mac = ?`, macB); n != 1 {
			t.Errorf("another neighbour is there since %d, want 1", n)
		}
	}()
	for i, device := range []int64{id, other} {
		f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen) VALUES (?, 'a.example', 1, 1)`, device)
		f.exec(`INSERT INTO normal (device_id, kind, source, created_at, last_seen)
			VALUES (?, 'beacon', 'owner', 1, 1)`, device)
		f.exec(`INSERT INTO incident (id, device_id, indicator, class, state, count, first_seen, last_seen)
			VALUES (?, ?, 'a.example', 'threat', 'open', 1, 1, 1)`, i+1, device)
		f.exec(`INSERT INTO delivery (incident_id, kind, channel_id, title, body, state, created_at, next_at)
			VALUES (?, 'incident', 1, '', '', 'pending', 1, 1)`, i+1)
		f.exec(`INSERT INTO signal (device_id, kind, state, first_seen, last_seen, incident_id)
			VALUES (?, 'beacon', 'escalated', 1, 1, ?)`, device, i+1)
		f.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms)
			VALUES (1, ?, '', 'a.example', 1, 'allowed', 0, 0, 1)`, device)
	}

	if err := f.Remove(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"device_addr", "device_domain", "normal", "incident", "signal"} {
		if got := query[string](f, `SELECT group_concat(device_id) FROM `+table); got != strconv.FormatInt(other, 10) {
			t.Errorf("%s holds rows of %s, want only %d", table, got, other)
		}
	}
	if got := query[string](f, `SELECT group_concat(incident_id) FROM delivery`); got != "2" {
		t.Errorf("deliveries of incidents %s, want 2", got)
	}
	if n := query[int](f, `SELECT count(*) FROM query`); n != 2 {
		t.Errorf("%d queries, want 2", n)
	}
	if n := query[int](f, `SELECT count(*) FROM query WHERE device_id IS NULL`); n != 1 {
		t.Errorf("%d queries without a device, want 1", n)
	}
	f.wantHeld(0, 0)
	f.wantPolicy(ip1, filter.DefaultPolicy)

	// Within the time the cache would have answered.
	again := f.resolve(ip1, t0)
	if again == id || again == other {
		t.Errorf("the device asking again is %d, a known id", again)
	}
	f.wantPolicy(ip1, filter.DefaultPolicy)
	if !query[bool](f, `SELECT name = '' AND name_owner = 0 AND learned_at IS NULL AND policy_id IS NULL
		FROM device WHERE id = ?`, again) {
		t.Error("the new device has something of the old one")
	}

	if err := f.Remove(t.Context(), id); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
	if !slices.Equal(told, []int64{id}) {
		t.Errorf("told %v, want once %d", told, id)
	}
	// A lower id leaves the highest one known.
	if err := f.Remove(t.Context(), again); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if last := f.resolve(ip1, t0); last <= again {
		t.Errorf("id %d given again, the highest was %d", last, again)
	}
}

func TestCacheIsBounded(t *testing.T) {
	f := newFixture(t)
	for i := range maxCached {
		f.cache[netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})] = entry{id: -1}
	}
	f.resolve(ip1, t0)
	if n := len(f.cache); n != maxCached {
		t.Errorf("%d entries, want %d", n, maxCached)
	}
	if _, ok := f.cache[ip1]; !ok {
		t.Error("the new entry is not cached")
	}
}

// When a device last asked is known to the second, from the cache too, and goes with the device.
func TestDevices_lastAsked(t *testing.T) {
	f := newFixture(t)
	want := func(want map[int64]time.Time) {
		t.Helper()
		if !maps.EqualFunc(f.asked, want, time.Time.Equal) {
			t.Errorf("asked = %v, want %v", f.asked, want)
		}
	}
	at := func(seconds int) time.Time { return t0.Add(time.Duration(seconds) * time.Second) }
	a, b := f.resolve(ip1, t0), f.resolve(ip2, t0)
	f.resolve(ip1, at(50))
	f.resolve(ip1, at(40)) // late
	want(map[int64]time.Time{a: at(50), b: t0})
	f.resolve(ip2, at(90))
	want(map[int64]time.Time{a: at(50), b: at(90)})
	f.merge(b, a, JoinedOwner)
	want(map[int64]time.Time{a: at(90)})

	// The ghost asked last.
	f.macs[ip1] = macA
	f.resolve(ip1, at(100))
	ip3 := netip.MustParseAddr("192.0.2.3")
	f.resolve(ip3, at(120))
	f.macs[ip3] = macA
	f.resolve(ip3, at(110))
	want(map[int64]time.Time{a: at(120)})

	f.Forget(a)
	want(nil)
	f.resolve(ip1, at(130))
	if err := f.Remove(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	want(nil)

	for i := range int64(maxCached) {
		f.asked[-1-i] = t0
	}
	id := f.resolve(ip1, t0)
	if _, ok := f.asked[id]; !ok || len(f.asked) != maxCached {
		t.Errorf("%d devices, the new one among them %v, want %d", len(f.asked), ok, maxCached)
	}
}

func TestResolveError(t *testing.T) {
	f := newFixture(t)
	if _, err := f.Resolve(t.Context(), netip.Addr{}, t0); err == nil {
		t.Error("resolved the zero address")
	}
	_ = f.db.Close()
	if _, err := f.Resolve(t.Context(), ip1, t0); err == nil {
		t.Error("resolved on a closed database")
	}
}

func TestNameDue(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macA
	id := f.resolve(ip1, t0)
	f.resolve(ip2, t0.Add(time.Second)) // the most recent address
	var asked []netip.Addr
	answer := "printer.example."
	var failure error
	f.opt.PTR = func(_ context.Context, ip netip.Addr) (string, bool, error) {
		asked = append(asked, ip)
		return answer, answer != "" && failure == nil, failure
	}
	step := func(now time.Time, wantAsked int, wantName string) {
		t.Helper()
		if err := f.nameDue(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if len(asked) != wantAsked {
			t.Fatalf("asked for %v, want %d lookups", asked, wantAsked)
		}
		if name := query[string](f, `SELECT name FROM device WHERE id = ?`, id); name != wantName {
			t.Errorf("name = %q, want %q", name, wantName)
		}
	}
	step(t0, 1, "printer.example")
	if asked[0] != ip2 {
		t.Errorf("asked for %s, want %s", asked[0], ip2)
	}
	answer = "other.example"
	step(t0.Add(nameAge), 1, "printer.example")
	answer = ""
	later := t0.Add(nameAge + time.Second)
	step(later, 3, "printer.example") // both addresses
	step(later, 3, "printer.example") // but not over and over
	answer = "other.example"
	later = later.Add(nameEvery)
	step(later, 4, "other.example")
	step(later.Add(nameAge), 4, "other.example")
	later = later.Add(nameAge + time.Second)
	failure = errors.New("timeout")
	step(later, 6, "other.example")
}

// What a first lookup left open is asked again soon, while the device is still new, and so is one that slept through
// its daily lookup. Only names that are settled hold for nameAge.
func TestNameDue_settles(t *testing.T) {
	timeout := errors.New("timeout")
	type told struct {
		ptr, announced string
		annErr         error
	}
	for _, tc := range []struct {
		name  string
		first told
		again bool // asked again after nameEvery
		keys  string
	}{
		{"everyone answered", told{"tv.lan", "Den", nil}, false, "den tv"},
		{"one has no name", told{"tv.lan", "", nil}, false, "tv"},
		{"factory name, and the device did not answer", told{"iphone.lan", "", timeout}, true, "iphone"},
		{"own name, but the device did not answer", told{"tv.lan", "", timeout}, true, "tv"},
		{"factory names alone", told{"iphone.lan", "iPhone", nil}, true, "iphone"},
		{"factory name and an own one", told{"iphone.lan", "Maxs iPhone", nil}, false, "iphone maxsiphone"},
		{"no name", told{}, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			id := f.resolve(ip1, t0)
			answers, asked := tc.first, 0
			f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) {
				asked++
				return answers.ptr, answers.ptr != "", nil
			}
			f.opt.Announced = func(context.Context, netip.Addr) (string, bool, error) {
				return answers.announced, answers.announced != "", answers.annErr
			}
			round := func(now time.Time, want int) {
				t.Helper()
				f.resolve(ip1, now) // still there
				f.nameRound(now)
				if asked != want {
					t.Fatalf("after %s: asked %d times, want %d", now.Sub(t0), asked, want)
				}
			}
			round(t0, 1)
			if got := f.claims(id); got != tc.keys {
				t.Errorf("keys = %q, want %q", got, tc.keys)
			}
			if held := len(f.naming.tries) != 0; held != tc.again {
				t.Errorf("tries = %v", f.naming.tries)
			}
			answers = told{"tv.lan", "Den", nil}
			n, settled := 1, t0
			if tc.again {
				n, settled = 2, t0.Add(nameEvery)
			}
			round(t0.Add(nameEvery), n)
			round(settled.Add(nameAge), n)

			// Asleep once a day later: the intervals begin anew.
			answers.annErr = timeout
			daily := settled.Add(nameAge + time.Second)
			round(daily, n+1)
			round(daily.Add(nameEvery-time.Second), n+1)
			round(daily.Add(nameEvery), n+2)
			answers.annErr = nil
			round(daily.Add(3*nameEvery), n+3)
			round(daily.Add(3*nameEvery+nameAge), n+3)
		})
	}
}

// A device without a key is asked at growing intervals, whether it says that it has no name or nothing at all.
func TestNameDue_backsOff(t *testing.T) {
	for _, failure := range []error{nil, errors.New("timeout")} {
		t.Run(fmt.Sprint(failure), func(t *testing.T) {
			f := newFixture(t)
			f.resolve(ip1, t0)
			var asked []time.Duration
			var now time.Duration
			f.opt.Announced = func(context.Context, netip.Addr) (string, bool, error) {
				asked = append(asked, now)
				return "", false, failure
			}
			for now = 0; now < 72*time.Hour; now += nameEvery {
				f.resolve(ip1, t0.Add(now)) // still there
				f.nameRound(t0.Add(now))
			}
			// 2, 4, 8 … 1024 minutes, then a day each.
			var want []time.Duration
			for at, wait := time.Duration(0), nameEvery; at < 72*time.Hour; wait = min(2*wait, nameAge) {
				want = append(want, at)
				at += wait
			}
			if len(want) != 12 || !slices.Equal(asked, want) {
				t.Errorf("asked after %v, want %v", asked, want)
			}
			if got := f.naming.tries; len(got) != 1 {
				t.Errorf("tries = %v, want those of the one device", got)
			}
		})
	}
}

// Renamed back to the automatic name, a device is asked in the next round, however long it would have had to wait.
func TestNameDue_afterTheNameIsGivenBack(t *testing.T) {
	f := newFixture(t)
	id := f.resolve(ip1, t0)
	asked := 0
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) { asked++; return "", false, nil }
	f.nameRound(t0)
	f.nameRound(t0.Add(time.Second))
	if asked != 1 {
		t.Fatalf("asked %d times, want 1", asked)
	}
	if err := f.Rename(t.Context(), id, ""); err != nil {
		t.Fatal(err)
	}
	f.nameRound(t0.Add(2 * time.Second))
	if asked != 2 {
		t.Errorf("asked %d times, want 2", asked)
	}
}

// What is held of a device goes with it, also when it goes while it is asked.
func TestNameDue_triesAreFreed(t *testing.T) {
	for name, gone := range map[string]func(f *fixture, id, other int64) error{
		"removed": func(f *fixture, id, _ int64) error { return f.Remove(f.t.Context(), id) },
		"merged": func(f *fixture, id, other int64) error {
			return f.Merge(f.t.Context(), id, other, JoinedOwner)
		},
		"forgotten": func(f *fixture, id, _ int64) error { f.Forget(id); return nil },
	} {
		for _, during := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, during the lookup %v", name, during), func(t *testing.T) {
				f := newFixture(t)
				other, id := f.resolve(ip1, t0), f.resolve(ip2, t0)
				leave := func() {
					if err := gone(f, id, other); err != nil {
						t.Error(err)
					}
				}
				f.opt.PTR = func(_ context.Context, ip netip.Addr) (string, bool, error) {
					if during && ip == ip2 {
						leave()
					}
					return "", false, nil
				}
				f.nameRound(t0)
				if !during {
					if len(f.naming.tries) != 2 {
						t.Fatalf("tries = %v, want two", f.naming.tries)
					}
					leave()
				}
				if _, ok := f.naming.tries[id]; ok || len(f.naming.tries) != 1 {
					t.Errorf("tries = %v, want only those of device %d", f.naming.tries, other)
				}
			})
		}
	}
	t.Run("not seen for long", func(t *testing.T) {
		f := newFixture(t)
		f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) { return "", false, nil }
		f.resolve(ip1, t0)
		f.nameRound(t0)
		if len(f.naming.tries) != 1 {
			t.Fatalf("tries = %v, want one", f.naming.tries)
		}
		f.nameRound(t0.Add(nameAddrAge + time.Second))
		if len(f.naming.tries) != 0 {
			t.Errorf("tries = %v, want none", f.naming.tries)
		}
	})
}

// The most recent address is often a link-local one, at which the device cannot be asked.
func TestNameDue_asksWhereItCan(t *testing.T) {
	addr := netip.MustParseAddr
	for _, tc := range []struct {
		name string
		ips  []netip.Addr // the most recent first
		want netip.Addr   // the zero one: not asked
	}{
		{"behind a link-local one", []netip.Addr{addr("fe80::1"), ip2, ip1}, ip2},
		{"behind several", []netip.Addr{addr("fe80::1"), addr("169.254.0.1"), addr("::1"), addr("ff02::1"), ip1}, ip1},
		{"nowhere", []netip.Addr{addr("fe80::1"), addr("127.0.0.1"), addr("::")}, netip.Addr{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			for i, ip := range tc.ips {
				f.macs[ip] = macA
				f.resolve(ip, t0.Add(-time.Duration(i)*time.Second))
			}
			f.wantDevices(1)
			reverse := 0
			f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) { reverse++; return "tv.lan", true, nil }
			var asked []netip.Addr
			f.opt.Announced = func(_ context.Context, ip netip.Addr) (string, bool, error) {
				asked = append(asked, ip)
				return "Den", true, nil
			}
			f.nameRound(t0)
			if reverse != 1 {
				t.Fatalf("%d reverse lookups, want 1", reverse) // the round did reach it
			}
			var want []netip.Addr
			keys := "tv"
			if tc.want.IsValid() {
				want, keys = []netip.Addr{tc.want}, "den tv"
			}
			if !slices.Equal(asked, want) {
				t.Errorf("asked at %v, want %v", asked, want)
			}
			if got := f.claims(query[int64](f, `SELECT id FROM device`)); got != keys {
				t.Errorf("keys = %q, want %q", got, keys)
			}
		})
	}
}

// A name a source no longer tells is no longer the device's, whatever became of the other source. One that did not
// answer may still have its own.
func TestNameDue_forgetsOldNames(t *testing.T) {
	timeout := errors.New("timeout")
	for _, tc := range []struct {
		name           string
		ptr, announced string // "" for none
		ptrErr, annErr error
		want           string
	}{
		{"another name", "annas-phone.lan", "Annas Phone", nil, nil, "announced annasphone, ptr annasphone"},
		{"another name, no announced one", "annas-phone.lan", "", nil, nil, "ptr annasphone"},
		{"the device is asleep", "annas-phone.lan", "", nil, timeout, "announced maxsown, ptr annasphone"},
		{"the router is down", "", "Annas Phone", timeout, nil, "announced annasphone, ptr maxsphone"},
		{"the other's name", "maxs-own.lan", "", nil, nil, "ptr maxsown"},
		{"no name at all", "", "", nil, nil, ""},
		{"a name without a key", "***.lan", "", nil, timeout, "announced maxsown"},
		{"nobody answers", "", "", timeout, timeout, "announced maxsown, ptr maxsphone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			id := f.resolve(ip1, t0)
			claims := func() string {
				return query[string](f, `SELECT coalesce(group_concat(source || ' ' || claim, ', ' ORDER BY source, claim), '')
					FROM device_claim WHERE device_id = ?`, id)
			}
			f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) { return "maxs-phone.lan", true, nil }
			f.opt.Announced = func(context.Context, netip.Addr) (string, bool, error) { return "Maxs Own", true, nil }
			f.nameRound(t0)
			if got := claims(); got != "announced maxsown, ptr maxsphone" {
				t.Fatalf("keys = %q", got)
			}
			asked := 0
			f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) { return tc.ptr, tc.ptr != "", tc.ptrErr }
			f.opt.Announced = func(context.Context, netip.Addr) (string, bool, error) {
				asked++
				return tc.announced, tc.announced != "", tc.annErr
			}
			f.nameRound(t0.Add(nameAge + time.Second))
			if asked != 1 {
				t.Fatalf("asked %d times, want once", asked)
			}
			if got := claims(); got != tc.want {
				t.Errorf("keys = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNameDue_triesTheDevicesAddresses(t *testing.T) {
	addr := func(n int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(n)}) }
	for _, tc := range []struct {
		name      string
		age       time.Duration // of address 1, the named one
		more      int           // later addresses without a name
		broken    int           // the address that gets no answer, 0 for none
		wantAsked int
		wantName  string
		checked   bool
	}{
		{"behind one without a name", time.Hour, 1, 0, 2, "printer.example", true},
		{"behind one without an answer", time.Hour, 2, 3, 3, "printer.example", true},
		{"no answer about the named one", time.Hour, 1, 1, 2, "", false},
		{"seen too long ago", nameAddrAge + time.Second, 1, 0, 1, "", false},
		{"behind too many", time.Hour, nameAddrsMax, 0, nameAddrsMax, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			for i := range tc.more + 1 {
				at := t0.Add(-tc.age)
				if i > 0 {
					at = t0.Add(time.Duration(i-tc.more) * time.Minute)
				}
				f.macs[addr(i+1)] = macA
				f.resolve(addr(i+1), at)
			}
			f.wantDevices(1)
			var asked []netip.Addr
			f.opt.PTR = func(_ context.Context, ip netip.Addr) (string, bool, error) {
				asked = append(asked, ip)
				if ip == addr(tc.broken) {
					return "", false, errors.New("timeout")
				}
				return "printer.example.", ip == addr(1), nil
			}
			if err := f.nameDue(t.Context(), t0); err != nil {
				t.Fatal(err)
			}
			if len(asked) != tc.wantAsked || asked[0] != addr(tc.more+1) {
				t.Errorf("asked for %v, want %d from the most recent on", asked, tc.wantAsked)
			}
			if name := query[string](f, `SELECT name FROM device`); name != tc.wantName {
				t.Errorf("name = %q, want %q", name, tc.wantName)
			}
			if got := query[bool](f, `SELECT name_checked_at IS NOT NULL FROM device`); got != tc.checked {
				t.Errorf("checked = %v, want %v", got, tc.checked)
			}
		})
	}
}

func TestRename(t *testing.T) {
	f := newFixture(t)
	id := f.resolve(ip1, t0)
	during := func() {} // the lookup
	asked := 0
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) {
		asked++
		during()
		return "tv.example.", true, nil
	}
	rename := func(name string) {
		t.Helper()
		if err := f.Rename(t.Context(), id, name); err != nil {
			t.Fatal(err)
		}
	}
	round := func(now time.Time, wantAsked int) {
		t.Helper()
		if err := f.nameDue(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if asked != wantAsked {
			t.Fatalf("%d lookups, want %d", asked, wantAsked)
		}
	}
	want := func(name string) {
		t.Helper()
		if got := query[string](f, `SELECT name FROM device WHERE id = ?`, id); got != name {
			t.Errorf("name = %q, want %q", got, name)
		}
	}
	// Named by the owner while the lookup is on its way, then in later rounds.
	during = func() { rename(" Living room ") }
	round(t0, 1)
	want("Living room")
	round(t0.Add(nameAge+time.Second), 2)
	want("Living room")

	during = func() {}
	rename("Kitchen") // the one that was looked up stays behind it
	rename("")
	want("tv.example")
	round(t0, 3)
	want("tv.example")
	rename("") // nothing to give back, but looked up again
	want("tv.example")
	round(t0, 4)

	for _, name := range []string{strings.Repeat("ü", maxNameRunes+1), "a\nb"} {
		if err := f.Rename(t.Context(), id, name); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", name, err)
		}
	}
	want("tv.example")
	rename(strings.Repeat("ü", maxNameRunes))
	if err := f.Rename(t.Context(), 99, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
}

func TestNameDue_removedDuringTheLookup(t *testing.T) {
	f := newFixture(t)
	id := f.resolve(ip1, t0)
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) {
		if err := f.Remove(t.Context(), id); err != nil {
			t.Error(err)
		}
		f.resolve(ip1, t0)
		return "tv.example", true, nil
	}
	if err := f.nameDue(t.Context(), t0); err != nil {
		t.Fatal(err)
	}
	f.wantDevices(1)
	if !query[bool](f, `SELECT name = '' AND name_checked_at IS NULL FROM device`) {
		t.Error("the new device was named by the old one's lookup")
	}
}

func (f *fixture) nameRound(now time.Time) {
	f.t.Helper()
	if err := f.nameDue(f.t.Context(), now); err != nil {
		f.t.Fatal(err)
	}
}

// claims are the keys of a device, in their order, whoever told them.
func (f *fixture) claims(device int64) string {
	f.t.Helper()
	return query[string](f, `SELECT coalesce(group_concat(claim, ' ' ORDER BY claim), '')
		FROM (SELECT DISTINCT claim FROM device_claim WHERE device_id = ?)`, device)
}

func TestNameDue_ownersNameStays(t *testing.T) {
	f := newFixture(t)
	id := f.resolve(ip1, t0)
	if err := f.Rename(t.Context(), id, "Living room"); err != nil {
		t.Fatal(err)
	}
	asked := 0
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) {
		asked++
		return "tv-7.lan.", true, nil
	}
	f.opt.Announced = func(context.Context, netip.Addr) (string, bool, error) { return "Dr. Max", true, nil }
	for _, step := range []struct {
		at        time.Duration
		wantAsked int
		wantSeen  time.Duration
	}{{0, 1, 0}, {nameAge, 1, 0}, {nameAge + time.Second, 2, nameAge + time.Second}} {
		f.nameRound(t0.Add(step.at))
		if asked != step.wantAsked {
			t.Errorf("after %s: asked %d times, want %d", step.at, asked, step.wantAsked)
		}
		if got := f.claims(id); got != "drmax tv7" {
			t.Errorf("keys = %q", got)
		}
		if got := query[int64](f, `SELECT min(seen_at) FROM device_claim`); got != t0.Add(step.wantSeen).UnixMilli() {
			t.Errorf("after %s: seen_at = %d", step.at, got)
		}
	}
	if got := query[string](f, `SELECT name || name_owner || auto_name FROM device`); got != "Living room1tv-7.lan" {
		t.Errorf("name = %q", got)
	}
}

func TestNameDue_sources(t *testing.T) {
	type answer struct {
		name string
		err  error
	}
	timeout := errors.New("timeout")
	for _, tc := range []struct {
		name           string
		ptr, announced *answer // nil: no such source
		wantName       string
		wantClaims     string
		wantChecked    bool
	}{
		{"both", &answer{name: "maxs-iphone.lan."}, &answer{name: "Maxs iPhone"}, "maxs-iphone.lan", "maxsiphone", true},
		{"two names", &answer{name: "tv.lan"}, &answer{name: "Den"}, "tv.lan", "den tv", true},
		{"announced alone", &answer{}, &answer{name: " Maxs\n iPhone "}, "Maxs iPhone", "maxsiphone", true},
		{"announced is cut", nil, &answer{name: strings.Repeat("ü", maxNameRunes+1)},
			strings.Repeat("ü", maxNameRunes), strings.Repeat("ü", maxNameRunes), true},
		{"asleep, but the router knows it", &answer{name: "tv.lan"}, &answer{err: timeout}, "tv.lan", "tv", false},
		{"asleep and unknown", &answer{}, &answer{err: timeout}, "", "", false},
		{"asleep, no reverse lookup", nil, &answer{err: timeout}, "", "", false},
		{"announced, the router is down", &answer{err: timeout}, &answer{name: "Den"}, "Den", "den", false},
		{"no name anywhere", &answer{}, &answer{}, "", "", false},
		{"a name without a key", &answer{}, &answer{name: "***"}, "***", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.macs[ip1], f.macs[ip2] = macA, macA
			f.resolve(ip1, t0)
			id := f.resolve(ip2, t0.Add(time.Second))
			source := func(a *answer) func(context.Context, netip.Addr) (string, bool, error) {
				if a == nil {
					return nil
				}
				return func(context.Context, netip.Addr) (string, bool, error) { return a.name, a.name != "", a.err }
			}
			f.opt.PTR = source(tc.ptr)
			var asked []netip.Addr
			announced := source(tc.announced)
			f.opt.Announced = func(ctx context.Context, ip netip.Addr) (string, bool, error) {
				asked = append(asked, ip)
				return announced(ctx, ip)
			}
			f.nameRound(t0.Add(time.Second))
			if !slices.Equal(asked, []netip.Addr{ip2}) {
				t.Errorf("the device was asked at %v, want the most recent address alone", asked)
			}
			if got := query[string](f, `SELECT name FROM device`); got != tc.wantName {
				t.Errorf("name = %q, want %q", got, tc.wantName)
			}
			if got := f.claims(id); got != tc.wantClaims {
				t.Errorf("keys = %q, want %q", got, tc.wantClaims)
			}
			if got := query[bool](f, `SELECT name_checked_at IS NOT NULL FROM device`); got != tc.wantChecked {
				t.Errorf("checked = %v, want %v", got, tc.wantChecked)
			}
		})
	}
}

func TestNameDue_roundIsBounded(t *testing.T) {
	const more = 5
	addr := func(n int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(n)}) }
	f := newFixture(t)
	for i := range nameRoundMax + more {
		f.resolve(addr(i+1), t0)
	}
	asked := map[netip.Addr]int{}
	f.opt.Announced = func(_ context.Context, ip netip.Addr) (string, bool, error) {
		asked[ip]++
		return "", false, errors.New("timeout")
	}
	f.nameRound(t0)
	if len(asked) != nameRoundMax {
		t.Fatalf("asked %d devices, want %d", len(asked), nameRoundMax)
	}
	// Those that did not get their turn come next.
	f.nameRound(t0.Add(time.Second))
	if len(asked) != nameRoundMax+more {
		t.Errorf("asked %d devices after two rounds, want %d", len(asked), nameRoundMax+more)
	}

	// A device never checked comes before the ones checked long ago, and those in the order of their last check.
	f.exec(`UPDATE device SET name_checked_at = 1000 + id`)
	fresh := addr(100)
	later := t0.Add(time.Minute)
	f.resolve(fresh, later)
	f.naming.reset()
	clear(asked)
	f.nameRound(later)
	if asked[fresh] != 1 || asked[addr(1)] != 1 || asked[addr(nameRoundMax-1)] != 1 || len(asked) != nameRoundMax {
		t.Errorf("asked %v, want the new device and the longest unchecked", asked)
	}
}

func TestNameDue_goesOnAfterAnError(t *testing.T) {
	f := newFixture(t)
	first := f.resolve(ip1, t0)
	second := f.resolve(ip2, t0)
	f.exec(`CREATE TRIGGER broken BEFORE INSERT ON device_claim WHEN NEW.device_id = ` + strconv.FormatInt(first, 10) +
		` BEGIN SELECT raise(ABORT, 'broken'); END`)
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) { return "tv.lan", true, nil }
	if err := f.nameDue(t.Context(), t0); err == nil {
		t.Error("no error")
	}
	if got := f.claims(first); got != "" {
		t.Errorf("keys of the first = %q", got)
	}
	if got := f.claims(second); got == "" {
		t.Error("the second was not named")
	}
}

func TestNameDue_newDeviceWakesRun(t *testing.T) {
	f := newFixture(t)
	asked := make(chan netip.Addr, 8)
	f.opt.Announced = func(_ context.Context, ip netip.Addr) (string, bool, error) {
		asked <- ip
		return "Den", true, nil
	}
	f.resolve(ip1, time.Now()) // Run goes by the real clock
	f.resolve(ip2, time.Now()) // nobody has taken the first wake yet: must not block
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); f.Run(ctx) }()
	waittest.Recv(t, "first device asked", asked)
	waittest.Recv(t, "second device asked", asked)
	waittest.For(t, "Run back at its wait", func() bool {
		return len(f.naming.wake) == 0 && query[int](f, `SELECT count(*) FROM device WHERE name_checked_at IS NULL`) == 0
	})
	ip3 := netip.MustParseAddr("192.0.2.3")
	f.resolve(ip3, time.Now())
	if ip := waittest.Recv(t, "new device asked", asked); ip != ip3 {
		t.Errorf("asked %s, want %s", ip, ip3)
	}
	cancel()
	waittest.Done(t, "Run returned", done)
}

func TestNameDueCancelled(t *testing.T) {
	f := newFixture(t)
	f.resolve(ip1, t0)
	ctx, cancel := context.WithCancel(t.Context())
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) { cancel(); return "", false, nil }
	if err := f.nameDue(ctx, t0); err == nil {
		t.Error("no error")
	}
	if !query[bool](f, `SELECT name_checked_at IS NULL FROM device`) {
		t.Error("a lookup cut short counts as checked")
	}
}

func TestRun(t *testing.T) {
	f := newFixture(t)
	f.resolve(ip1, time.Now()) // Run goes by the real clock
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) { return "tv.example", true, nil }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); f.Run(ctx) }()
	waittest.For(t, "device named", func() bool {
		return query[string](f, `SELECT name FROM device`) == "tv.example"
	})
	cancel()
	waittest.Done(t, "Run returned", done)
}

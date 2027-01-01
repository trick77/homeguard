package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ncruces/go-sqlite3"
	"github.com/trick77/ship/kit/migrate"
	"github.com/trick77/ship/kit/schemadoc"
)

func open(t *testing.T, path string) *Store {
	t.Helper()
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func fresh(t *testing.T) *Store {
	t.Helper()
	return open(t, filepath.Join(t.TempDir(), FileName))
}

func (s *Store) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := s.DB.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s %v: %v", query, args, err)
	}
}

// refused fails t unless the statement breaks the constraint want.
func (s *Store) refused(t *testing.T, want sqlite3.ExtendedErrorCode, query string, args ...any) {
	t.Helper()
	if _, err := s.DB.ExecContext(t.Context(), query, args...); !errors.Is(err, want) {
		t.Errorf("%s %v: err = %v, want %v", query, args, err, want)
	}
}

func TestOpenTwice(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	st := open(t, path)
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(t.Context(), "k", "v"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := open(t, path).Setting(t.Context(), "k"); err != nil || !ok || v != "v" {
		t.Errorf("after reopen = %q, %v, %v", v, ok, err)
	}
}

func TestOpenError(t *testing.T) {
	if st, err := Open(t.Context(), filepath.Join(t.TempDir(), "missing", FileName)); err == nil {
		_ = st.Close()
		t.Error("opened a database in a missing directory")
	}
}

func TestSettings(t *testing.T) {
	st := fresh(t)
	check := func(want string, wantOK bool) {
		t.Helper()
		if v, ok, err := st.Setting(t.Context(), "k"); err != nil || v != want || ok != wantOK {
			t.Errorf("setting = %q, %v, %v, want %q, %v", v, ok, err, want, wantOK)
		}
	}
	check("", false)
	for _, v := range []string{"one", "two", ""} {
		if err := st.SetSetting(t.Context(), "k", v); err != nil {
			t.Fatal(err)
		}
		check(v, true)
	}
	for range 2 { // the second finds nothing to delete
		if err := st.DeleteSetting(t.Context(), "k"); err != nil {
			t.Fatal(err)
		}
		check("", false)
	}
}

const (
	addDevice   = `INSERT INTO device (id, first_seen, last_seen) VALUES (?, 1, 1)`
	addIncident = `INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen)
		VALUES (?, ?, ?, ?, 1, 1, 1)`
	addQuery = `INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms)
		VALUES (1, ?, '192.0.2.1', 'a.example', 1, ?, 0, 0, 1)`
	addDelivery = `INSERT INTO delivery (incident_id, kind, channel_id, title, body, state, created_at, next_at)
		VALUES (?, ?, 1, '', '', ?, 1, 1)`
	addKindIncident = `INSERT INTO incident (device_id, indicator, kind, class, state, count, first_seen, last_seen)
		VALUES (1, ?, ?, 'threat', 'open', 1, 1, 1)`
	addSignal = `INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen)
		VALUES (?, ?, ?, ?, 1, 1)`
	addNormal = `INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
		VALUES (?, ?, ?, ?, 1, 1)`
)

// rows returns the query's rows, each printed.
func (s *Store) rows(t *testing.T, query string) []string {
	t.Helper()
	rs, err := s.DB.QueryContext(t.Context(), query)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer func() { _ = rs.Close() }()
	cols, err := rs.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rs.Next() {
		vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%v", vals))
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A database of an older build, with a history this one does not know, is refused.
func TestOpenOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	db, err := sql.Open("sqlite3", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	old := &Store{DB: db}
	old.exec(t, migrate.SQLite.CreateTable)
	old.exec(t, `INSERT INTO `+migrate.Table+` (name) VALUES ('0001_init.sql')`)
	old.exec(t, `CREATE TABLE device (id INTEGER PRIMARY KEY) STRICT`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(t.Context(), path)
	if err == nil {
		_ = st.Close()
		t.Fatal("opened a database of an older build")
	}
	for _, want := range []string{"written by version 0.8.1 or older", "export a backup", "empty data directory"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to say %q", err, want)
		}
	}
}

// migrationsBefore are the names of the migrations up to the one numbered number, without it.
func migrationsBefore(t *testing.T, number string) []string {
	t.Helper()
	names, err := fs.Glob(migrations(), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(names, func(name string) bool { return name >= number })
}

// openAt opens a database that has only the migrations names.
func openAt(t *testing.T, path string, names ...string) *Store {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range names {
		b, err := fs.ReadFile(migrations(), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: b}
	}
	db, err := sql.Open("sqlite3", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := migrate.Up(t.Context(), db, files, migrate.Options{Dialect: migrate.SQLite}); err != nil {
		t.Fatal(err)
	}
	return &Store{DB: db}
}

// 0002 rebuilds signal and normal: every row stays with all its columns, the indexes too. The query log stays as it is,
// and no id of a deleted query is given again.
func TestDecoyFreezeBypassMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_schema.sql")
	old.exec(t, addDevice, 1)
	old.exec(t, addKindIncident, BehaviourIndicator, IncidentKindBehaviour)
	old.exec(t, `INSERT INTO signal (id, device_id, kind, subject, detail, state, count, first_seen, last_seen, digested_at,
		closed_at, incident_id, verdict, verdict_at, counted_at, damped) VALUES
		(3, 1, 'beacon', 'a.example', '{"n":1}', 'escalated', 4, 5, 6, 7, 8, (SELECT id FROM incident), 'unclear', 9, 10, 0),
		(7, 1, 'new_destination', 'b.example', '{}', 'open', 1, 11, 12, NULL, NULL, NULL, 'likely_harmless', 13, NULL, 1)`)
	old.exec(t, `INSERT INTO normal (id, device_id, kind, subject, source, created_at, last_seen) VALUES
		(2, 1, 'beacon', 'a.example', 'learned', 3, 4), (6, 1, 'nx_burst', '', 'owner', 5, 6)`)
	old.exec(t, `INSERT INTO query (id, ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule,
		answer_ip, duration_ms, note) VALUES
		(2, 10, 1, '192.0.2.1', 'a.example', 1, 'allowed', 1, 0, NULL, '', '198.51.100.1', 7, 'safesearch'),
		(3, 11, NULL, '192.0.2.2', 'b.example', 28, 'ad_blocked', 0, 3, 4, 'example', '', 8, ''),
		(9, 12, 1, '192.0.2.1', 'c.example', 1, 'allowed', 0, 0, NULL, '', '', 1, '')`)
	old.exec(t, `DELETE FROM query WHERE id = 9`)
	queries := []string{
		`SELECT id, device_id, kind, subject, detail, state, count, first_seen, last_seen, digested_at, closed_at,
			incident_id, verdict, verdict_at, counted_at, damped FROM signal ORDER BY id`,
		`SELECT id, device_id, kind, subject, source, created_at, last_seen FROM normal ORDER BY id`,
		`SELECT id, ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule, answer_ip, duration_ms,
			note FROM query ORDER BY id`,
		`SELECT tbl_name, name, sql FROM sqlite_schema WHERE type = 'index' AND tbl_name IN ('signal', 'normal', 'query')
			AND name NOT IN ('query_name', 'query_rule') -- of a later migration
			ORDER BY name`,
	}
	var before [][]string
	for _, q := range queries {
		before = append(before, old.rows(t, q))
	}
	before[2][1] = strings.Replace(before[2][1], " ad_blocked ", " blocked ", 1) // a later migration renames it
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for i, q := range queries {
		if got := st.rows(t, q); len(got) == 0 || !slices.Equal(got, before[i]) {
			t.Errorf("%s\n got %v\nwant %v", q, got, before[i])
		}
	}
	st.exec(t, addQuery, 1, ResultAllowed)
	for query, want := range map[string][]string{
		`SELECT max(id) FROM query`:                                 {"[10]"},
		`SELECT name FROM sqlite_sequence WHERE name LIKE 'query%'`: {"[query]"},
		`SELECT origin, asked_at FROM incident`:                     {"[ <nil>]"},
		`SELECT frozen_at FROM device`:                              {"[<nil>]"},
		`SELECT banned_at FROM device`:                              {"[<nil>]"},
		`SELECT keep_dns FROM policy`:                               {"[0]"},
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
	const keepDNS = `UPDATE policy SET keep_dns = ?`
	st.exec(t, keepDNS, 1)
	st.refused(t, sqlite3.CONSTRAINT_CHECK, keepDNS, 2)
}

// 0003 adds what a policy blocks: one from before blocks nothing, and its new rows go with it.
func TestServicesMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_schema.sql", "0002_decoy_freeze_bypass.sql")
	old.exec(t, `INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}
	st := open(t, path)
	const (
		addService = `INSERT INTO policy_service (policy_id, service) VALUES (?, 'tiktok')`
		addFree    = `INSERT INTO policy_free_time (policy_id, weekday, from_min, to_min) VALUES (2, ?, ?, ?)`
		rows       = `SELECT (SELECT count(*) FROM policy_service), (SELECT count(*) FROM policy_free_time)`
	)
	if got := st.rows(t, rows); !slices.Equal(got, []string{"[0 0]"}) {
		t.Errorf("rows = %v", got)
	}
	st.exec(t, addService, 2)
	st.refused(t, sqlite3.CONSTRAINT_FOREIGNKEY, addService, 3)
	st.exec(t, addFree, 1, 1350, 1440)
	for _, bad := range [][]any{{0, 1, 2}, {8, 1, 2}, {1, 1440, 1}, {1, 1, 1441}, {1, 5, 5}} {
		st.refused(t, sqlite3.CONSTRAINT_CHECK, addFree, bad...)
	}
	st.exec(t, `DELETE FROM policy WHERE id = 2`)
	if got := st.rows(t, rows); !slices.Equal(got, []string{"[0 0]"}) {
		t.Errorf("rows after the policy = %v", got)
	}
}

// 0004 takes away what Private Relay raised, and nothing else.
func TestRelayNoSignalMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_schema.sql", "0002_decoy_freeze_bypass.sql", "0003_services.sql")
	old.exec(t, addDevice, 1)
	old.exec(t, `INSERT INTO signal (id, device_id, kind, subject, state, first_seen, last_seen) VALUES
		(1, 1, 'bypass', 'private-relay', 'open', 1, 1), (2, 1, 'bypass', 'private-relay', 'dismissed', 1, 1),
		(3, 1, 'bypass', 'google', 'open', 1, 1), (4, 1, 'beacon', 'private-relay', 'open', 1, 1)`)
	old.exec(t, `INSERT INTO normal (id, device_id, kind, subject, source, created_at, last_seen) VALUES
		(1, 1, 'bypass', 'private-relay', 'owner', 1, 1), (2, 1, 'bypass', 'google', 'owner', 1, 1)`)
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for query, want := range map[string][]string{
		`SELECT id FROM signal ORDER BY id`: {"[3]", "[4]"},
		`SELECT id FROM normal ORDER BY id`: {"[2]"},
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
}

// 0005 has the devices the owner named asked again, and no other.
func TestAutoNameMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_schema.sql", "0002_decoy_freeze_bypass.sql", "0003_services.sql",
		"0004_relay_no_signal.sql")
	old.exec(t, `INSERT INTO device (id, name, name_owner, name_checked_at, first_seen, last_seen) VALUES
		(1, 'tv.lan', 0, 5, 1, 1), (2, 'Mine', 1, 5, 1, 1)`)
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	got := st.rows(t, `SELECT id, name, auto_name = '', coalesce(name_checked_at, 0) FROM device ORDER BY id`)
	if want := []string{"[1 tv.lan 1 5]", "[2 Mine 1 0]"}; !slices.Equal(got, want) {
		t.Errorf("devices = %v, want %v", got, want)
	}
}

// 0006 rebuilds signal and normal: every column of a row survives, and one open signal of a kind stays the limit.
func TestVPNSignalMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_schema.sql", "0002_decoy_freeze_bypass.sql", "0003_services.sql",
		"0004_relay_no_signal.sql", "0005_device_auto_name.sql")
	const (
		signals = `SELECT * FROM signal ORDER BY id`
		normals = `SELECT * FROM normal ORDER BY id`
		addVPN  = `INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen)
			VALUES (1, 'vpn', 'nordvpn', 'open', 1, 1)`
	)
	old.exec(t, addDevice, 1)
	old.exec(t, addIncident, 1, "x", ClassThreat, IncidentOpen)
	old.exec(t, `INSERT INTO signal (id, device_id, kind, subject, detail, state, count, first_seen, last_seen,
		digested_at, closed_at, incident_id, verdict, verdict_at, counted_at, damped) VALUES
		(3, 1, 'beacon', 'a.example', '{"count":4}', 'escalated', 5, 6, 7, 8, 9, (SELECT max(id) FROM incident),
			'unclear', 10, 11, 1),
		(4, 1, 'bypass', 'google', '{}', 'open', 1, 2, 3, NULL, NULL, NULL, NULL, NULL, NULL, 0)`)
	old.exec(t, `INSERT INTO normal (id, device_id, kind, subject, source, created_at, last_seen) VALUES
		(5, 1, 'bypass', 'quad9', 'owner', 6, 7), (6, 1, 'beacon', 'b.example', 'learned', 8, 9)`)
	wantSignals, wantNormals := old.rows(t, signals), old.rows(t, normals)
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	if got := st.rows(t, signals); len(got) != 2 || !slices.Equal(got, wantSignals) {
		t.Errorf("signals = %v, want %v", got, wantSignals)
	}
	if got := st.rows(t, normals); len(got) != 2 || !slices.Equal(got, wantNormals) {
		t.Errorf("normals = %v, want %v", got, wantNormals)
	}
	st.exec(t, addVPN)
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addVPN)
}

// 0018 rebuilds signal and normal once more, in a database that has the other migrations behind it.
func TestDomainBurstMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, before(t, "0018")...)
	const (
		signals  = `SELECT * FROM signal ORDER BY id`
		normals  = `SELECT * FROM normal ORDER BY id`
		indexes  = `SELECT name, sql FROM sqlite_schema WHERE type = 'index' AND tbl_name IN ('signal', 'normal') ORDER BY name`
		addBurst = `INSERT INTO signal (device_id, kind, state, first_seen, last_seen)
			VALUES (1, 'domain_burst', 'open', 1, 1)`
	)
	old.exec(t, addDevice, 1)
	old.exec(t, addIncident, 1, "x", ClassThreat, IncidentOpen)
	old.exec(t, `INSERT INTO signal (id, device_id, kind, subject, detail, state, count, first_seen, last_seen,
		digested_at, closed_at, incident_id, verdict, verdict_at, counted_at, damped) VALUES
		(3, 1, 'beacon', 'a.example', '{"count":4}', 'escalated', 5, 6, 7, 8, 9, (SELECT max(id) FROM incident),
			'unclear', 10, 11, 1),
		(4, 1, 'vpn', 'nordvpn', '{}', 'open', 1, 2, 3, NULL, NULL, NULL, NULL, NULL, NULL, 0)`)
	old.exec(t, `INSERT INTO normal (id, device_id, kind, subject, source, created_at, last_seen) VALUES
		(5, 1, 'vpn', 'nordvpn', 'owner', 6, 7), (6, 1, 'beacon', 'b.example', 'learned', 8, 9)`)
	want := map[string][]string{}
	for _, q := range []string{signals, normals, indexes} {
		want[q] = old.rows(t, q)
	}
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for q, rows := range want {
		if got := st.rows(t, q); len(got) < 2 || !slices.Equal(got, rows) {
			t.Errorf("%s = %v, want %v", q, got, rows)
		}
	}
	st.exec(t, addBurst)
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addBurst)
}

// before returns the migrations ahead of the one with that number.
func before(t *testing.T, number string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("migrations", "*.sql"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		if name := filepath.Base(f); name < number {
			names = append(names, name)
		}
	}
	return names
}

// 0009 rebuilds delivery: every column of a row survives, and the index that finds what is due.
func TestDeliveryTestMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_schema.sql", "0002_decoy_freeze_bypass.sql", "0003_services.sql",
		"0004_relay_no_signal.sql", "0005_device_auto_name.sql", "0006_vpn_signal.sql", "0007_device_ban.sql",
		"0008_neighbour.sql")
	const (
		deliveries = `SELECT * FROM delivery ORDER BY id`
		index      = `SELECT sql FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'delivery'`
	)
	old.exec(t, addDevice, 1)
	old.exec(t, addIncident, 1, "x", ClassThreat, IncidentOpen)
	old.exec(t, `INSERT INTO channel (id, name, url_enc) VALUES (1, 'c', x'00')`)
	old.exec(t, `INSERT INTO delivery (id, incident_id, kind, channel_id, title, body, state, attempts, created_at,
		next_at, sent_at, error) VALUES
		(3, (SELECT max(id) FROM incident), 'incident', 1, 'a', 'b', 'sent', 2, 4, 5, 6, 'c'),
		(4, NULL, 'digest', 1, 'd', 'e', 'pending', 0, 7, 8, NULL, '')`)
	want, wantIndex := old.rows(t, deliveries), old.rows(t, index)
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	if got := st.rows(t, deliveries); len(got) != 2 || !slices.Equal(got, want) {
		t.Errorf("deliveries = %v, want %v", got, want)
	}
	if got := st.rows(t, index); len(got) != 1 || !slices.Equal(got, wantIndex) {
		t.Errorf("indexes = %v, want %v", got, wantIndex)
	}
}

// 0010 rebuilds list, which policy_list references: every column of a row survives, who uses a list too, and a deleted
// list still takes its uses along.
func TestListClassesMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_schema.sql", "0002_decoy_freeze_bypass.sql", "0003_services.sql",
		"0004_relay_no_signal.sql", "0005_device_auto_name.sql", "0006_vpn_signal.sql", "0007_device_ban.sql",
		"0008_neighbour.sql", "0009_delivery_test.sql")
	const (
		lists   = `SELECT * FROM list ORDER BY id`
		uses    = `SELECT policy_id, list_id FROM policy_list ORDER BY policy_id, list_id`
		addList = `INSERT INTO list (url, class) VALUES (?, ?)`
	)
	old.exec(t, `INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
	old.exec(t, `INSERT INTO list (id, catalog_id, name, url, content, class, enabled, rules, updated_at, error,
		stale_notified) VALUES
		(2, 'a', '', 'https://lists.example/a', NULL, 'ads', 1, 3, 4, 'e', 1),
		(5, 't', '', 'https://lists.example/t', NULL, 'threat', 1, 6, 7, '', 0),
		(6, NULL, 'Mine', NULL, 'x.example', 'allow', 1, 1, 8, '', 0),
		(9, NULL, '', 'https://lists.example/off', NULL, 'threat', 0, 0, NULL, '', 0)`)
	old.exec(t, `INSERT INTO policy_list (policy_id, list_id) VALUES (1, 2), (2, 2), (2, 6)`)
	wantLists, wantUses := old.rows(t, lists), old.rows(t, uses)
	wantLists[0] = strings.Replace(wantLists[0], " ads ", " nuisance ", 1) // a later migration renames it
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	if got := st.rows(t, lists); len(got) != 4 || !slices.Equal(got, wantLists) {
		t.Errorf("lists = %v, want %v", got, wantLists)
	}
	if got := st.rows(t, uses); len(got) != 3 || !slices.Equal(got, wantUses) {
		t.Errorf("uses = %v, want %v", got, wantUses)
	}
	st.exec(t, addList, "https://lists.example/r", "resolvers")
	st.exec(t, addList, "https://lists.example/s", "engines")
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addList, "https://lists.example/o", "other")
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addList, "https://lists.example/a", ClassNuisance)
	st.refused(t, sqlite3.CONSTRAINT_FOREIGNKEY, `INSERT INTO policy_list (policy_id, list_id) VALUES (1, 99)`)
	st.exec(t, `DELETE FROM list WHERE id = 2`)
	if got := st.rows(t, uses); !slices.Equal(got, []string{"[2 6]"}) {
		t.Errorf("uses after a deleted list = %v", got)
	}
}

// 0012 takes the decoy names away and the incidents about one, with what was sent about them; every other incident and
// its deliveries stay. So does one that a threat list's hits counted on too, and what a lost message would have told is
// held again.
func TestDropDecoyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_schema.sql", "0002_decoy_freeze_bypass.sql", "0003_services.sql",
		"0004_relay_no_signal.sql", "0005_device_auto_name.sql", "0006_vpn_signal.sql", "0007_device_ban.sql",
		"0008_neighbour.sql", "0009_delivery_test.sql", "0010_list_classes.sql", "0011_stat_slot.sql")
	old.exec(t, addDevice, 1)
	old.exec(t, `INSERT INTO decoy (name, created_at) VALUES ('trap.example', 1)`)
	old.exec(t, `INSERT INTO incident (id, device_id, indicator, origin, class, state, count, first_seen, last_seen,
		notified_at, notified_with) VALUES
		(1, 1, 'trap.example', 'decoy', 'threat', 'open', 1, 1, 1, 5, NULL),
		(2, 1, 'bad.example', '', 'threat', 'open', 1, 1, 1, 5, 1),
		(3, 1, 'old.example', 'lookback', 'threat', 'resolved', 1, 1, 1, NULL, NULL),
		(4, 1, 'told.example', 'decoy', 'threat', 'open', 1, 1, 1, 6, NULL),
		(5, 1, 'worse.example', '', 'threat', 'open', 1, 1, 1, 6, 4),
		(6, 1, 'listed.example', 'decoy', 'threat', 'open', 2, 1, 1, NULL, NULL)`)
	old.exec(t, `INSERT INTO channel (id, name, url_enc) VALUES (1, 'c', x'00')`)
	old.exec(t, `INSERT INTO delivery (id, incident_id, kind, channel_id, title, body, state, created_at, next_at) VALUES
		(1, 1, 'incident', 1, '', '', 'pending', 5, 5), (2, 2, 'incident', 1, '', '', 'sent', 1, 1),
		(3, 4, 'incident', 1, '', '', 'sent', 6, 6)`)
	old.exec(t, `INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, rule, duration_ms, note)
		VALUES (1, 1, '192.0.2.1', 'trap.example', 1, 'threat_blocked', 0, 0, 'trap.example', 0, 'decoy'),
		(2, 1, '192.0.2.1', 'listed.example', 1, 'threat_blocked', 0, 0, 'listed.example', 0, '')`)
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for query, want := range map[string][]string{
		`SELECT id, origin, held, notified_at, notified_with FROM incident ORDER BY id`: {
			"[2  1 <nil> <nil>]", "[3 lookback 0 <nil> <nil>]", "[5  0 6 <nil>]", "[6  0 <nil> <nil>]"},
		`SELECT id FROM delivery`:                                 {"[2]"},
		`SELECT count(*) FROM sqlite_schema WHERE name = 'decoy'`: {"[0]"},
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
}

// 0015 renames a result, a counter and a class. Every row stays with its other columns, also those that hang on a list
// or an incident.
func TestBlockedNuisanceMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_schema.sql", "0002_decoy_freeze_bypass.sql", "0003_services.sql",
		"0004_relay_no_signal.sql", "0005_device_auto_name.sql", "0006_vpn_signal.sql", "0007_device_ban.sql",
		"0008_neighbour.sql", "0009_delivery_test.sql", "0010_list_classes.sql", "0011_stat_slot.sql",
		"0012_drop_decoy.sql", "0013_same_as_why.sql", "0014_dns_route.sql")
	old.exec(t, addDevice, 1)
	old.exec(t, addDevice, 2)
	old.exec(t, `INSERT INTO query (id, ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule,
		duration_ms, note, route_id) VALUES
		(1, 10, 1, '192.0.2.1', 'ad_blocked', 1, 'ad_blocked', 0, 0, 2, 'ad_blocked', 1, '', NULL),
		(2, 11, 1, '192.0.2.1', 'b.example', 28, 'ad_blocked', 0, 3, NULL, '', 2, 'frozen', 4),
		(3, 12, NULL, '192.0.2.2', 'c.example', 1, 'allowed', 1, 0, NULL, '', 3, '', 4),
		(4, 13, 2, '192.0.2.3', 'd.example', 1, 'threat_blocked', 0, 0, 5, 'd.example', 4, '', NULL)`)
	old.exec(t, `INSERT INTO query_hour (hour, result, cached, count) VALUES
		(1, 'allowed', 0, 10), (1, 'allowed', 1, 11), (1, 'ad_blocked', 0, 12), (1, 'ad_blocked', 1, 13),
		(1, 'threat_blocked', 0, 14), (2, 'ad_blocked', 0, 15)`)
	old.exec(t, `INSERT INTO stat_slot (slot, kind, key, count) VALUES
		(1, 'allowed', '', 20), (1, 'allowed_cached', '', 21), (1, 'ad_blocked', '', 22), (1, 'threat_blocked', '', 23),
		(1, 'time_cache', '5', 24), (1, 'time_upstream', '10', 25), (1, 'limited', '', 26), (2, 'ad_blocked', '', 27)`)
	old.exec(t, `INSERT INTO stat_hour (hour, kind, key, count) VALUES
		(1, 'blocked_ads', '0', 30), (1, 'blocked_ads', '2', 31), (2, 'blocked_ads', '2', 32),
		(1, 'blocked_threats', '5', 33), (1, 'qtype', '1', 34), (1, 'name', 'blocked_ads', 35),
		(1, 'upstream_time', '192.0.2.9:53	5', 36), (1, 'limited', '', 37)`)
	old.exec(t, `INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
	old.exec(t, `INSERT INTO list (id, catalog_id, name, url, content, class, enabled, rules, updated_at, error,
		stale_notified) VALUES
		(2, 'a', '', 'https://lists.example/a', NULL, 'ads', 1, 3, 4, 'e', 1),
		(3, NULL, 'Mine', NULL, 'x.example', 'ads', 1, 1, 5, '', 0),
		(5, 't', '', 'https://lists.example/t', NULL, 'threat', 1, 6, 7, '', 0),
		(6, NULL, 'ads', NULL, 'y.example', 'allow', 1, 1, 8, '', 0),
		(7, 'r', '', 'https://lists.example/r', NULL, 'resolvers', 0, 0, NULL, '', 0),
		(9, 's', '', 'https://lists.example/s', NULL, 'engines', 1, 9, 10, '', 0)`)
	old.exec(t, `INSERT INTO policy_list (policy_id, list_id) VALUES (1, 2), (2, 2), (2, 3), (2, 6)`)
	old.exec(t, `INSERT INTO dns_route (id, position, name) VALUES (4, 1, 'ads'), (7, 0, 'Other')`)
	old.exec(t, `INSERT INTO dns_route_domain (route_id, domain) VALUES (4, 'ads.example')`)
	old.exec(t, `INSERT INTO dns_route_list (route_id, list_id) VALUES (4, 2), (4, 3), (7, 2)`)
	old.exec(t, `INSERT INTO dns_route_upstream (id, route_id, position, address) VALUES (1, 4, 0, 'tls://192.0.2.8:853')`)
	old.exec(t, `INSERT INTO incident (id, device_id, indicator, list_id, class, state, count, first_seen, last_seen,
		notified_at, resolved_at, kind, explanation, passed_at, notified_passed, held, notified_with, origin, asked_at)
		VALUES
		(1, 1, 'bad.example', 5, 'threat', 'open', 2, 3, 4, 5, NULL, 'list', NULL, 6, 1, 0, NULL, '', NULL),
		(2, 1, 'worse.example', 5, 'threat', 'open', 1, 3, 4, 5, NULL, 'list', NULL, NULL, 0, 1, 1, 'lookback', 7),
		(3, 2, 'behaviour', NULL, 'threat', 'resolved', 1, 3, 4, NULL, 8, 'behaviour', 'why', NULL, 0, 0, NULL, '', NULL),
		(4, 2, 'ad.example', 2, 'ads', 'resolved', 1, 3, 4, NULL, 9, 'list', NULL, NULL, 0, 0, NULL, '', NULL)`)
	old.exec(t, `INSERT INTO channel (id, name, url_enc) VALUES (1, 'c', x'00')`)
	for _, incident := range []any{1, 3, 4, nil} {
		old.exec(t, addDelivery, incident, DeliveryIncident, DeliverySent)
	}
	old.exec(t, `INSERT INTO signal (id, device_id, kind, subject, state, first_seen, last_seen, incident_id) VALUES
		(1, 2, 'beacon', 'a.example', 'escalated', 1, 2, 3), (2, 2, 'beacon', 'b.example', 'open', 1, 2, NULL)`)
	old.exec(t, `INSERT INTO summary (week, facts, text, created_at) VALUES
		(20260216, '{"queries":7,"adBlocked":2,"threatBlocked":1}', 'adBlocked', 1), (20260209, '{}', '', 1)`)

	// The columns by name: that of an incident's class moves. A renamed value is read under its new name before too.
	const renamed = `CASE %[1]s WHEN 'ad_blocked' THEN 'blocked' WHEN 'blocked_ads' THEN 'blocked'
		WHEN 'ads' THEN 'nuisance' ELSE %[1]s END`
	queries := map[string]int{
		`SELECT id, ts, device_id, client_ip, name, qtype, ` + fmt.Sprintf(renamed, "result") + `, cached, rcode, list_id,
			rule, answer_ip, duration_ms, note, route_id FROM query ORDER BY id`: 4,
		`SELECT hour, ` + fmt.Sprintf(renamed, "result") + `, cached, count FROM query_hour ORDER BY count`: 6,
		`SELECT slot, ` + fmt.Sprintf(renamed, "kind") + `, key, count FROM stat_slot ORDER BY count`:       8,
		`SELECT hour, ` + fmt.Sprintf(renamed, "kind") + `, key, count FROM stat_hour ORDER BY count`:       8,
		`SELECT id, catalog_id, name, url, content, ` + fmt.Sprintf(renamed, "class") + `, enabled, rules, updated_at,
			error, stale_notified FROM list ORDER BY id`: 6,
		`SELECT policy_id, list_id FROM policy_list ORDER BY policy_id, list_id`:  4,
		`SELECT * FROM dns_route ORDER BY id`:                                     2,
		`SELECT * FROM dns_route_domain ORDER BY route_id, domain`:                1,
		`SELECT route_id, list_id FROM dns_route_list ORDER BY route_id, list_id`: 3,
		`SELECT * FROM dns_route_upstream ORDER BY id`:                            1,
		`SELECT id, device_id, indicator, list_id, ` + fmt.Sprintf(renamed, "class") + `, state, count, first_seen,
			last_seen, notified_at, resolved_at, kind, explanation, passed_at, notified_passed, held, notified_with,
			origin, asked_at FROM incident ORDER BY id`: 4,
		`SELECT * FROM delivery ORDER BY id`: 4,
		`SELECT * FROM signal ORDER BY id`:   2,
		`SELECT week, replace(facts, '"adBlocked":2', '"blocked":2'), text, created_at FROM summary ORDER BY week`: 2,
		// Not how many there are, but that none is lost.
		`SELECT tbl_name, name, sql FROM sqlite_schema WHERE type = 'index' ORDER BY tbl_name, name`: 0,
		`SELECT name, ncol, wr, strict FROM pragma_table_list WHERE schema = 'main' ORDER BY name`:   0,
		`SELECT "table", "from", "to", on_delete FROM sqlite_schema s, pragma_foreign_key_list(s.name) f
			WHERE s.type = 'table' ORDER BY s.name, f.id`: 0,
	}
	before := map[string][]string{}
	for q, n := range queries {
		before[q] = old.rows(t, q)
		if len(before[q]) == 0 || n > 0 && len(before[q]) != n {
			t.Fatalf("%s\n has %d rows, want %d", q, len(before[q]), n)
		}
	}
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := openAt(t, path, migrationsBefore(t, "0016")...) // a later one may add tables
	for q := range queries {
		if got := st.rows(t, q); !slices.Equal(got, before[q]) {
			t.Errorf("%s\n got %v\nwant %v", q, got, before[q])
		}
	}
	for query, want := range map[string]string{
		`SELECT count(*) FROM query WHERE result = 'ad_blocked'`:                      "[0]",
		`SELECT count(*) FROM query WHERE result = 'blocked'`:                         "[2]",
		`SELECT sum(count) FROM query_hour WHERE result = 'blocked'`:                  "[40]",
		`SELECT sum(count) FROM stat_slot WHERE kind = 'blocked'`:                     "[49]",
		`SELECT sum(count) FROM stat_hour WHERE kind = 'blocked'`:                     "[93]",
		`SELECT count(*) FROM list WHERE class = 'nuisance'`:                          "[2]",
		`SELECT count(*) FROM incident WHERE class = 'nuisance'`:                      "[1]",
		`SELECT facts FROM summary WHERE week = 20260216`:                             `[{"queries":7,"blocked":2,"threatBlocked":1}]`,
		`SELECT count(*) FROM pragma_foreign_key_check`:                               "[0]",
		`SELECT count(*) FROM sqlite_schema WHERE name LIKE '%\_new%' ESCAPE '\'`:     "[0]",
		`SELECT count(*) FROM sqlite_schema WHERE sql LIKE '%class\_new%' ESCAPE '\'`: "[0]",
	} {
		if got := st.rows(t, query); !slices.Equal(got, []string{want}) {
			t.Errorf("%s = %v, want %s", query, got, want)
		}
	}

	for _, c := range []struct{ query, value, was string }{
		{`INSERT INTO query_hour (hour, result, cached, count) VALUES (9, ?, 0, 1)`, "blocked", "ad_blocked"},
		{`INSERT INTO stat_slot (slot, kind, key, count) VALUES (9, ?, '', 1)`, "blocked", "ad_blocked"},
		{`INSERT INTO stat_hour (hour, kind, key, count) VALUES (9, ?, '', 1)`, "blocked", "blocked_ads"},
		{`INSERT INTO list (url, class) VALUES ('https://lists.example/new', ?)`, "nuisance", "ads"},
		{`INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen)
			VALUES (1, 'new.example', ?, 'resolved', 1, 1, 1)`, "nuisance", "ads"},
	} {
		st.exec(t, c.query, c.value)
		st.refused(t, sqlite3.CONSTRAINT_CHECK, c.query, c.was)
	}

	// The references still work.
	st.exec(t, `DELETE FROM incident WHERE id IN (1, 3)`)
	st.exec(t, `DELETE FROM list WHERE id = 2`)
	for query, want := range map[string][]string{
		`SELECT notified_with FROM incident WHERE id = 2`:                  {"[<nil>]"},
		`SELECT incident_id FROM signal WHERE id = 1`:                      {"[<nil>]"},
		`SELECT incident_id FROM delivery ORDER BY id`:                     {"[4]", "[<nil>]"},
		`SELECT policy_id, list_id FROM policy_list ORDER BY policy_id, 2`: {"[2 3]", "[2 6]"},
		`SELECT route_id, list_id FROM dns_route_list`:                     {"[4 3]"},
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
}

// A deleted policy takes its domains and the use of its lists along and leaves its devices to the default one.
func TestDeletePolicy(t *testing.T) {
	st := fresh(t)
	const (
		addRule = `INSERT INTO rule (policy_id, domain, action) VALUES (?, ?, 'block')`
		addUse  = `INSERT INTO policy_list (policy_id, list_id) VALUES (?, ?)`
	)
	st.exec(t, `INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, `INSERT INTO policy (name) VALUES ('Kids')`)
	st.exec(t, `INSERT INTO list (id, url, class) VALUES (1, 'https://lists.example/1', 'nuisance')`)
	for _, policy := range []any{nil, 1, 2} { // one domain, once in each of them and once for all
		st.exec(t, addRule, policy, "a.example")
		st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addRule, policy, "a.example")
	}
	st.refused(t, sqlite3.CONSTRAINT_FOREIGNKEY, addRule, 9, "a.example")
	st.exec(t, addUse, 1, 1)
	st.exec(t, addUse, 2, 1)
	st.refused(t, sqlite3.CONSTRAINT_FOREIGNKEY, addUse, 9, 1)
	st.refused(t, sqlite3.CONSTRAINT_FOREIGNKEY, addUse, 1, 9)
	st.exec(t, addDevice, 1)
	st.exec(t, `UPDATE device SET policy_id = 2`)
	st.refused(t, sqlite3.CONSTRAINT_FOREIGNKEY, `UPDATE device SET policy_id = 9`)

	st.exec(t, `DELETE FROM policy WHERE id = 2`)
	st.exec(t, `INSERT INTO policy (name) VALUES ('Next')`)
	for query, want := range map[string][]string{
		`SELECT policy_id FROM rule ORDER BY policy_id`: {"[<nil>]", "[1]"},
		`SELECT policy_id, list_id FROM policy_list`:    {"[1 1]"},
		`SELECT policy_id FROM device`:                  {"[<nil>]"},
		`SELECT id FROM policy WHERE name = 'Next'`:     {"[3]"}, // never the deleted one's id
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
	st.exec(t, `DELETE FROM list`)
	if got := st.rows(t, `SELECT * FROM policy_list`); len(got) != 0 {
		t.Errorf("a deleted list is still in use: %v", got)
	}
}

func TestOneOpenSignal(t *testing.T) {
	st := fresh(t)
	st.exec(t, addDevice, 1)
	st.exec(t, addDevice, 2)
	st.exec(t, addSignal, 1, SignalBeacon, "a.example", SignalOpen)
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addSignal, 1, SignalBeacon, "a.example", SignalOpen)
	st.exec(t, addSignal, 1, SignalBeacon, "b.example", SignalOpen)
	st.exec(t, addSignal, 1, SignalNewDestination, "a.example", SignalOpen)
	st.exec(t, addSignal, 2, SignalBeacon, "a.example", SignalOpen)
	for range 2 { // any number of closed ones
		st.exec(t, addSignal, 1, SignalBeacon, "a.example", SignalDismissed)
	}
	st.exec(t, addNormal, 1, SignalBeacon, "a.example", NormalLearned)
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addNormal, 1, SignalBeacon, "a.example", NormalOwner)
}

// A signal outlives the incident it was escalated to.
func TestDeleteSignalIncident(t *testing.T) {
	st := fresh(t)
	st.exec(t, addDevice, 1)
	st.exec(t, addKindIncident, BehaviourIndicator, IncidentKindBehaviour)
	st.exec(t, addSignal, 1, SignalBeacon, "a.example", SignalEscalated)
	st.exec(t, `UPDATE signal SET incident_id = (SELECT id FROM incident)`)
	st.exec(t, `DELETE FROM incident`)
	if got := st.rows(t, `SELECT incident_id FROM signal`); !slices.Equal(got, []string{"[<nil>]"}) {
		t.Errorf("signals = %v, want one without an incident", got)
	}
}

func TestOneOpenIncident(t *testing.T) {
	st := fresh(t)
	st.exec(t, addDevice, 1)
	st.exec(t, addDevice, 2)
	st.exec(t, addIncident, 1, "bad.example", ClassThreat, IncidentOpen)
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addIncident, 1, "bad.example", ClassThreat, IncidentOpen)
	st.exec(t, addIncident, 1, "worse.example", ClassThreat, IncidentOpen)
	st.exec(t, addIncident, 2, "bad.example", ClassThreat, IncidentOpen)
	for range 2 { // any number of resolved ones
		st.exec(t, `UPDATE incident SET state = ?, resolved_at = 2 WHERE state = ?`, IncidentResolved, IncidentOpen)
		st.exec(t, addIncident, 1, "bad.example", ClassThreat, IncidentOpen)
	}
}

// A kind the table takes but StatKinds lacks would never be deleted.
func TestStatKinds_complete(t *testing.T) {
	var table string
	if err := fresh(t).DB.QueryRowContext(t.Context(), `SELECT sql FROM sqlite_schema WHERE name = 'stat_hour'`).
		Scan(&table); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, m := range regexp.MustCompile(`'(\w+)'`).FindAllStringSubmatch(table, -1) {
		kinds = append(kinds, m[1])
	}
	if !slices.Equal(slices.Sorted(slices.Values(kinds)), slices.Sorted(slices.Values(StatKinds))) {
		t.Errorf("StatKinds = %v, the table takes %v", StatKinds, kinds)
	}
}

// 0016 counts the last day of the log, in full hours, and nothing older.
func TestTopHourMigration(t *testing.T) {
	const (
		hour  = 3_600_000
		addAt = `INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms)
			VALUES (?, ?, '192.0.2.1', ?, 1, ?, 0, 0, 1)`
	)
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, migrationsBefore(t, "0016")...)
	old.exec(t, addDevice, 1)
	old.exec(t, addDevice, 2)
	old.exec(t, addAt, 76*hour-1, 1, "old.example", ResultBlocked)
	old.exec(t, addAt, 76*hour, 1, "a.example", ResultBlocked)
	old.exec(t, addAt, 77*hour-1, 1, "a.example", ResultBlocked)
	old.exec(t, addAt, 100*hour, 1, "a.example", ResultAllowed)
	old.exec(t, addAt, 100*hour+1, 2, "a.example", ResultThreatBlocked)
	old.exec(t, addAt, 101*hour-1, nil, "a.example", ResultBlocked)
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for query, want := range map[string][]string{
		`SELECT hour / 3600000, device_id, queries, blocked FROM device_hour ORDER BY hour, device_id`: {
			"[76 1 2 2]", "[100 1 1 0]", "[100 2 1 1]"},
		`SELECT hour / 3600000, name, result, count FROM blocked_hour ORDER BY hour, result`: {
			"[76 a.example blocked 2]", "[100 a.example blocked 1]", "[100 a.example threat_blocked 1]"},
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
}

// The constants and the CHECK constraints spell the same values.
func TestEnumerations(t *testing.T) {
	st := fresh(t)
	st.exec(t, addDevice, 1)
	st.exec(t, `INSERT INTO channel (id, name, url_enc) VALUES (1, 'c', x'00')`)
	signalKinds := []string{SignalNewDestination, SignalBeacon, SignalNXBurst, SignalLookupData, SignalYoungDestination,
		SignalFrozen, SignalBypass, SignalVPN, SignalDomainBurst}
	verdicts := []string{VerdictLikelyHarmless, VerdictUnclear, VerdictLikelyMalicious}
	for _, tc := range []struct {
		query  string
		values []string
	}{
		{`INSERT INTO list (url, class) VALUES (?1, ?1)`, []string{ClassNuisance, ClassThreat}},
		{`INSERT INTO rule (domain, action) VALUES (?1, ?1)`, []string{ActionAllow, ActionBlock}},
		{`INSERT INTO query_hour (hour, result, cached, count) VALUES (1, ?, 0, 1)`,
			[]string{ResultAllowed, ResultBlocked, ResultThreatBlocked}},
		{`INSERT INTO blocked_hour (hour, name, result, count) VALUES (1, 'a.example', ?, 1)`,
			[]string{ResultBlocked, ResultThreatBlocked}},
		{`INSERT INTO stat_hour (hour, kind, key, count) VALUES (1, ?, '', 1)`, StatKinds},
		{`INSERT INTO stat_slot (slot, kind, key, count) VALUES (1, ?, '', 1)`, []string{SlotAllowed, SlotAllowedCached,
			SlotBlocked, SlotThreatBlocked, SlotTimeCache, SlotTimeUpstream, SlotLimited}},
		{`INSERT INTO incident (device_id, indicator, kind, class, state, count, first_seen, last_seen)
			VALUES (1, 'kind ' || ?1, ?1, 'threat', 'open', 1, 1, 1)`, []string{IncidentKindList, IncidentKindBehaviour}},
		{`INSERT INTO incident (device_id, indicator, origin, class, state, count, first_seen, last_seen)
			VALUES (1, 'origin ' || ?1, ?1, 'threat', 'open', 1, 1, 1)`,
			[]string{"", IncidentOriginLookback}},
		{`INSERT INTO frozen_domain (device_id, domain, source, added_at) VALUES (1, ?1, ?1, 1)`,
			[]string{FrozenSnapshot, FrozenOwner}},
		{`INSERT INTO signal (device_id, kind, state, first_seen, last_seen) VALUES (1, ?, 'open', 1, 1)`, signalKinds},
		{`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen)
			VALUES (1, 'beacon', 'state.example', ?, 1, 1)`,
			[]string{SignalOpen, SignalDismissed, SignalNormal, SignalEscalated, SignalExpired}},
		{`INSERT INTO normal (device_id, kind, source, created_at, last_seen) VALUES (1, ?, 'owner', 1, 1)`, signalKinds},
		{`INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
			VALUES (1, 'beacon', ?1, ?1, 1, 1)`, []string{NormalLearned, NormalOwner}},
		{`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, verdict)
			VALUES (1, 'beacon', 'verdict ' || ?1, 'open', 1, 1, ?1)`, verdicts},
		{`INSERT INTO verdict (kind, subject, device_kind, verdict, created_at)
			VALUES ('beacon', ?1, '', ?1, 1)`, verdicts},
		{`INSERT INTO device (kind, first_seen, last_seen) VALUES (?, 1, 1)`, append([]string{""}, DeviceKinds...)},
		// As device.Joined*: that package's tests import this one.
		{`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES (?1, 1, 1, 1, ?1)`,
			[]string{"seen", "name", "owner"}},
	} {
		for _, v := range tc.values {
			st.exec(t, tc.query, v)
		}
		st.refused(t, sqlite3.CONSTRAINT_CHECK, tc.query, "unknown") // "other" is a device kind
	}
	for _, v := range []string{ClassNuisance, ClassThreat} {
		st.exec(t, addIncident, 1, v, v, IncidentOpen)
		st.exec(t, addIncident, 1, v, v, IncidentResolved)
	}
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addIncident, 1, "x", "other", IncidentOpen)
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addIncident, 1, "x", ClassNuisance, "other")
	for _, v := range []string{DeliveryPending, DeliverySent, DeliveryFailed} {
		st.exec(t, addDelivery, nil, DeliveryIncident, v)
		st.exec(t, addDelivery, nil, DeliveryStaleList, v)
		st.exec(t, addDelivery, nil, DeliveryDigest, v)
		st.exec(t, addDelivery, nil, DeliveryTest, v)
	}
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addDelivery, nil, "other", DeliveryPending)
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addDelivery, nil, DeliveryIncident, "other")
}

func TestTimeClass(t *testing.T) {
	for _, tc := range []struct{ ms, want int64 }{
		{-1, 1}, {0, 1}, {1, 1}, {2, 2}, {3, 5}, {5, 5}, {6, 10}, {5000, 5000}, {5001, TimeOver}, {1 << 40, TimeOver},
	} {
		if got := TimeClass(tc.ms); got != tc.want {
			t.Errorf("TimeClass(%d) = %d, want %d", tc.ms, got, tc.want)
		}
	}
}

// A deleted device takes its addresses, MACs, names, incidents, their deliveries and all it learned along; its queries
// stay, without it, and so does a device it was suggested for.
func TestDeleteDevice(t *testing.T) {
	st := fresh(t)
	st.exec(t, addDevice, 1)
	st.exec(t, addDevice, 2)
	st.exec(t, `UPDATE device SET same_as = 1 WHERE id = 2`)
	st.exec(t, `INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined)
		VALUES ('02:00:00:00:00:01', 1, 1, 1, 'seen')`)
	st.exec(t, `INSERT INTO device_claim (device_id, source, claim, seen_at) VALUES (1, 'ptr', 'tv', 1), (1, 'announced', 'tv', 1)`)
	st.exec(t, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.0.2.1', 1, 1)`)
	st.exec(t, `INSERT INTO channel (id, name, url_enc) VALUES (1, 'c', x'00')`)
	st.exec(t, addIncident, 1, "bad.example", ClassThreat, IncidentOpen)
	st.exec(t, `INSERT INTO delivery (incident_id, kind, channel_id, title, body, state, created_at, next_at)
		SELECT id, 'incident', 1, '', '', 'pending', 1, 1 FROM incident`)
	st.exec(t, addQuery, 1, ResultAllowed)
	st.exec(t, `INSERT INTO device_domain (device_id, domain, first_seen, last_seen) VALUES (1, 'a.example', 1, 1)`)
	st.exec(t, `INSERT INTO frozen_domain (device_id, domain, source, added_at) VALUES (1, 'a.example', 'snapshot', 1)`)
	st.exec(t, `INSERT INTO device_hour (hour, device_id, queries, blocked) VALUES (1, 1, 1, 0), (1, 2, 1, 0)`)
	st.exec(t, `INSERT INTO device_peak (device_id, hour, domains) VALUES (1, 1, 5), (2, 1, 5)`)
	st.exec(t, addSignal, 1, SignalBeacon, "a.example", SignalOpen)
	st.exec(t, addNormal, 1, SignalBeacon, "a.example", NormalOwner)
	st.exec(t, `DELETE FROM device WHERE id = 1`)
	for query, want := range map[string]int{
		`SELECT count(*) FROM device WHERE same_as IS NULL`:  1,
		`SELECT count(*) FROM device_mac`:                    0,
		`SELECT count(*) FROM device_claim`:                  0,
		`SELECT count(*) FROM device_domain`:                 0,
		`SELECT count(*) FROM frozen_domain`:                 0,
		`SELECT count(*) FROM device_hour`:                   1,
		`SELECT count(*) FROM device_peak`:                   1,
		`SELECT count(*) FROM signal`:                        0,
		`SELECT count(*) FROM normal`:                        0,
		`SELECT count(*) FROM device_addr`:                   0,
		`SELECT count(*) FROM incident`:                      0,
		`SELECT count(*) FROM delivery`:                      0,
		`SELECT count(*) FROM query WHERE device_id IS NULL`: 1,
	} {
		var got int
		if err := st.DB.QueryRowContext(t.Context(), query).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %d, %v, want %d", query, got, err, want)
		}
	}
}

// TestSchemaDoc keeps docs/schema.md in step with the migrations; its name is what the doc's header says to run.
func TestSchemaDoc(t *testing.T) {
	s, err := schemadoc.Describe(t.Context(), fresh(t).DB, schemadoc.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	es, err := schemadoc.Entities(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := schemadoc.Render(s, es)
	if err != nil {
		t.Fatal(err)
	}
	schemadoc.Golden(t, doc, filepath.Join("..", "..", "..", "docs", "schema.md"))
}

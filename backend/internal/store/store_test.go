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

// openAt opens a new database at path that has only the named migrations.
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

// 0002 rebuilds delivery and extends device and incident: what 0001 held stays as it was.
func TestBehaviourMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_init.sql")
	old.exec(t, `INSERT INTO device (id, mac, name, first_seen, last_seen, queries, blocked)
		VALUES (1, '02:00:00:00:00:01', 'tv', 1, 2, 3, 4)`)
	old.exec(t, `INSERT INTO channel (id, name, url_enc, last_result, last_at) VALUES (1, 'c', x'0102', 'sent', 5)`)
	old.exec(t, `INSERT INTO incident (id, device_id, indicator, list_id, class, state, count, first_seen, last_seen,
		notified_at, resolved_at) VALUES (7, 1, 'bad.example', 3, 'threat', 'resolved', 2, 10, 11, 12, 13)`)
	old.exec(t, `INSERT INTO delivery (id, incident_id, kind, channel_id, title, body, state, attempts, created_at,
		next_at, sent_at, error) VALUES
		(4, 7, 'incident', 1, 't1', 'b1', 'sent', 2, 20, 21, 22, 'e1'),
		(9, NULL, 'stale_list', 1, 't2', 'b2', 'pending', 1, 30, 31, NULL, 'e2')`)
	queries := []string{
		`SELECT id, mac, name, name_checked_at, first_seen, last_seen, queries, blocked, muted_until FROM device`,
		`SELECT * FROM channel`,
		`SELECT id, device_id, indicator, list_id, class, state, count, first_seen, last_seen, notified_at, resolved_at
			FROM incident`,
		`SELECT * FROM delivery ORDER BY id`,
	}
	var before [][]string
	for _, q := range queries {
		before = append(before, old.rows(t, q))
	}
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for i, q := range queries {
		if got := st.rows(t, q); len(got) == 0 || !slices.Equal(got, before[i]) {
			t.Errorf("%s\n got %v\nwant %v", q, got, before[i])
		}
	}
	for query, want := range map[string]string{
		`SELECT learned_at, active_days, last_active_day FROM device`: "[<nil> 0 <nil>]",
		`SELECT kind FROM incident`:                                   "[" + IncidentKindList + "]",
	} {
		if got := st.rows(t, query); !slices.Equal(got, []string{want}) {
			t.Errorf("%s = %v, want %s", query, got, want)
		}
	}
	st.exec(t, addDelivery, nil, DeliveryDigest, DeliveryPending)
	st.exec(t, addKindIncident, BehaviourIndicator, IncidentKindBehaviour)
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addKindIncident, BehaviourIndicator, IncidentKindBehaviour)
	// The rebuilt table's foreign keys still hold and still cascade.
	st.refused(t, sqlite3.CONSTRAINT_FOREIGNKEY, addDelivery, 99, DeliveryIncident, DeliveryPending)
	st.exec(t, `DELETE FROM incident WHERE id = 7`)
	if got := st.rows(t, `SELECT id FROM delivery WHERE id IN (4, 9)`); !slices.Equal(got, []string{"[9]"}) {
		t.Errorf("deliveries after deleting the incident = %v, want [9]", got)
	}
	st.exec(t, `DELETE FROM channel`)
	if got := st.rows(t, `SELECT id FROM delivery`); len(got) != 0 {
		t.Errorf("deliveries after deleting the channel = %v, want none", got)
	}
}

// 0003 extends signal, device, incident and domain_age: what 0002 held stays as it was, and its signals count already.
func TestModelMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_init.sql", "0002_behaviour.sql")
	old.exec(t, `INSERT INTO device (id, mac, name, first_seen, last_seen, queries, blocked, learned_at, active_days,
		last_active_day) VALUES (1, '02:00:00:00:00:01', 'tv', 1, 2, 3, 4, 5, 6, 20261201)`)
	old.exec(t, `INSERT INTO incident (id, device_id, indicator, kind, class, state, count, first_seen, last_seen)
		VALUES (7, 1, ?, ?, 'threat', 'open', 2, 10, 11)`, BehaviourIndicator, IncidentKindBehaviour)
	old.exec(t, `INSERT INTO signal (id, device_id, kind, subject, detail, state, count, first_seen, last_seen,
		digested_at, closed_at, incident_id) VALUES
		(3, 1, 'beacon', 'a.example', '{"a":1}', 'open', 2, 20, 21, NULL, NULL, NULL),
		(4, 1, 'nx_burst', '', '{}', 'escalated', 1, 30, 31, 32, 33, 7)`)
	old.exec(t, `INSERT INTO domain_age (domain, registered_at, checked_at, error) VALUES ('a.example', NULL, 40, 'e')`)
	queries := []string{
		`SELECT id, mac, name, first_seen, last_seen, queries, blocked, learned_at, active_days, last_active_day
			FROM device`,
		`SELECT id, device_id, indicator, kind, class, state, count, first_seen, last_seen FROM incident`,
		`SELECT id, device_id, kind, subject, detail, state, count, first_seen, last_seen, digested_at, closed_at,
			incident_id FROM signal ORDER BY id`,
		`SELECT domain, registered_at, checked_at, error FROM domain_age`,
	}
	var before [][]string
	for _, q := range queries {
		before = append(before, old.rows(t, q))
	}
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for i, q := range queries {
		if got := st.rows(t, q); len(got) == 0 || !slices.Equal(got, before[i]) {
			t.Errorf("%s\n got %v\nwant %v", q, got, before[i])
		}
	}
	for query, want := range map[string][]string{
		`SELECT counted_at, damped, verdict, verdict_at FROM signal ORDER BY id`: {
			"[20 0 <nil> <nil>]", "[30 0 <nil> <nil>]",
		},
		`SELECT kind = '', kind_at FROM device`: {"[1 <nil>]"},
		`SELECT explanation FROM incident`:      {"[<nil>]"},
		`SELECT failures FROM domain_age`:       {"[0]"},
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
	// A new signal waits for its verdict.
	st.exec(t, addSignal, 1, SignalBeacon, "b.example", SignalOpen)
	if got := st.rows(t, `SELECT counted_at FROM signal WHERE subject = 'b.example'`); !slices.Equal(got,
		[]string{"[<nil>]"}) {
		t.Errorf("counted_at of a new signal = %v, want NULL", got)
	}
}

// 0004 rebuilds list and extends query: what 0003 held stays as it was, list ids above all, which the query log and
// the incidents keep.
func TestDNSMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_init.sql", "0002_behaviour.sql", "0003_model.sql")
	old.exec(t, `INSERT INTO list (id, catalog_id, url, class, enabled, rules, updated_at, error, stale_notified) VALUES
		(1, 'cat', 'https://lists.example/1', 'ads', 0, 0, NULL, '', 0),
		(2, NULL, 'https://lists.example/2', 'threat', 1, 20, 21, 'e', 1),
		(5, NULL, 'https://lists.example/5', 'ads', 1, 50, 51, '', 0)`)
	old.exec(t, `INSERT INTO setting (key, value) VALUES ('last_list_id', '7')`)
	old.exec(t, addDevice, 1)
	old.exec(t, addQuery, 1, ResultAllowed)
	old.exec(t, `INSERT INTO incident (id, device_id, indicator, list_id, class, state, count, first_seen, last_seen,
		notified_at) VALUES (7, 1, 'bad.example', 2, 'threat', 'open', 2, 10, 11, 12)`)
	queries := []string{
		`SELECT id, device_id, indicator, list_id, class, state, count, first_seen, last_seen, notified_at, resolved_at
			FROM incident`,
		`SELECT id, catalog_id, url, class, enabled, rules, updated_at, error, stale_notified FROM list ORDER BY id`,
		`SELECT * FROM setting`,
		`SELECT id, ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule, answer_ip, duration_ms
			FROM query`,
	}
	var before [][]string
	for _, q := range queries {
		before = append(before, old.rows(t, q))
	}
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for i, q := range queries {
		if got := st.rows(t, q); len(got) == 0 || !slices.Equal(got, before[i]) {
			t.Errorf("%s\n got %v\nwant %v", q, got, before[i])
		}
	}
	for query, want := range map[string][]string{
		`SELECT name = '', content FROM list`: {"[1 <nil>]", "[1 <nil>]", "[1 <nil>]"},
		`SELECT note = '' FROM query`:         {"[1]"},

		`SELECT passed_at, notified_passed FROM incident`: {"[<nil> 0]"},
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
	st.exec(t, `UPDATE incident SET passed_at = 13, notified_passed = 1`)
	st.refused(t, sqlite3.CONSTRAINT_CHECK, `UPDATE incident SET notified_passed = 2`)

	const addList = `INSERT INTO list (url, content, class) VALUES (?, ?, ?)`
	st.exec(t, addList, "https://lists.example/allow", nil, "allow")
	for range 2 { // any number without a URL
		st.exec(t, addList, nil, "a.example", ClassAds)
	}
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addList, "https://lists.example/both", "a.example", ClassAds)
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addList, nil, nil, ClassAds)
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addList, "https://lists.example/2", nil, ClassAds)

	const addRewrite = `INSERT INTO rewrite (domain, answer) VALUES (?, ?)`
	st.exec(t, addRewrite, "nas.example", "192.0.2.1")
	st.exec(t, addRewrite, "nas.example", "2001:db8::1")
	st.refused(t, sqlite3.CONSTRAINT_UNIQUE, addRewrite, "nas.example", "192.0.2.1")
}

// 0007 rebuilds rule and extends device: every device is in the default policy, which uses the lists that were on, and
// the own domains count for every policy.
func TestPolicyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_init.sql", "0002_behaviour.sql", "0003_model.sql", "0004_dns.sql", "0005_stats.sql",
		"0006_addr_info.sql")
	old.exec(t, `INSERT INTO list (id, url, class, enabled) VALUES
		(1, 'https://lists.example/1', 'ads', 1), (2, 'https://lists.example/2', 'ads', 0),
		(3, 'https://lists.example/3', 'allow', 1), (4, 'https://lists.example/4', 'allow', 0),
		(5, 'https://lists.example/5', 'threat', 1), (6, 'https://lists.example/6', 'threat', 0)`)
	old.exec(t, `INSERT INTO rule (domain, action) VALUES ('bad.example', 'block'), ('good.example', 'allow')`)
	old.exec(t, addDevice, 1)
	old.exec(t, addDevice, 2)
	old.exec(t, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.0.2.1', 1, 1)`)
	queries := []string{
		`SELECT id, url, class, enabled FROM list ORDER BY id`, `SELECT domain, action FROM rule ORDER BY domain`,
		`SELECT id, first_seen, last_seen FROM device ORDER BY id`, `SELECT * FROM device_addr`,
	}
	var before [][]string
	for _, q := range queries {
		before = append(before, old.rows(t, q))
	}
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for i, q := range queries {
		if got := st.rows(t, q); len(got) == 0 || !slices.Equal(got, before[i]) {
			t.Errorf("%s\n got %v\nwant %v", q, got, before[i])
		}
	}
	for query, want := range map[string][]string{
		`SELECT id, name, paused_until FROM policy`:                          {"[1 Default <nil>]"},
		`SELECT policy_id, list_id FROM policy_list ORDER BY list_id`:        {"[1 1]", "[1 3]"},
		`SELECT policy_id FROM rule`:                                         {"[<nil>]", "[<nil>]"},
		`SELECT policy_id, coalesce(policy_id, 1) FROM device ORDER BY id`:   {"[<nil> 1]", "[<nil> 1]"},
		`SELECT count(*) FROM device WHERE coalesce(policy_id, 1) = 1`:       {"[2]"},
		`SELECT count(*) FROM rule WHERE policy_id IS NULL AND domain <> ''`: {"[2]"},
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
}

// 0010 moves what a device is recognised by to device_mac: every device stays what it was, with the MAC it had.
func TestMigrateDeviceIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old := openAt(t, path, "0001_init.sql", "0002_behaviour.sql", "0003_model.sql", "0004_dns.sql", "0005_stats.sql",
		"0006_addr_info.sql", "0007_policy.sql", "0008_upstream.sql", "0009_device_name.sql")
	old.exec(t, `INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
	old.exec(t, `INSERT INTO device (id, mac, name, name_owner, name_checked_at, policy_id, first_seen, last_seen) VALUES
		(1, '02:00:00:00:00:01', 'tv', 0, 9, NULL, 1, 2), (2, NULL, 'Tablet', 1, NULL, 2, 3, 4),
		(5, '02:00:00:00:00:05', 'Phone', 1, 9, 2, 5, 6)`)
	old.exec(t, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.0.2.1', 1, 1)`)
	queries := []string{
		`SELECT id, mac, name, name_owner, policy_id, first_seen, last_seen FROM device ORDER BY id`,
		`SELECT * FROM device_addr`,
	}
	var before [][]string
	for _, q := range queries {
		before = append(before, old.rows(t, q))
	}
	if err := old.DB.Close(); err != nil {
		t.Fatal(err)
	}

	st := open(t, path)
	for i, q := range queries {
		if got := st.rows(t, q); len(got) == 0 || !slices.Equal(got, before[i]) {
			t.Errorf("%s\n got %v\nwant %v", q, got, before[i])
		}
	}
	for query, want := range map[string][]string{
		`SELECT mac, device_id, first_seen, last_seen, joined FROM device_mac ORDER BY mac`: {
			"[02:00:00:00:00:01 1 1 2 seen]", "[02:00:00:00:00:05 5 5 6 seen]",
		},
		`SELECT count(*) FROM device_claim`: {"[0]"},
		`SELECT name_checked_at, same_as, same_as_off FROM device`: {
			"[<nil> <nil> 0]", "[<nil> <nil> 0]", "[<nil> <nil> 0]",
		},
	} {
		if got := st.rows(t, query); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
	// Both sources may tell the same name, each once.
	const addClaim = `INSERT INTO device_claim (device_id, source, claim, seen_at) VALUES (1, ?, 'tv', 1)`
	st.exec(t, addClaim, "ptr")
	st.exec(t, addClaim, "announced")
	st.refused(t, sqlite3.CONSTRAINT_PRIMARYKEY, addClaim, "ptr")
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addClaim, "other")
}

// 0011 rebuilds the query log: every row stays, and no id of a deleted one is given again, also when none is left.
func TestSafeSearchMigration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		delete string
		left   int
	}{
		{"highest ids deleted", `DELETE FROM query WHERE id > 5`, 3},
		{"all deleted", `DELETE FROM query`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), FileName)
			old := openAt(t, path, "0001_init.sql", "0002_behaviour.sql", "0003_model.sql", "0004_dns.sql",
				"0005_stats.sql", "0006_addr_info.sql", "0007_policy.sql", "0008_upstream.sql", "0009_device_name.sql",
				"0010_device_identity.sql")
			old.exec(t, `INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
			old.exec(t, addDevice, 1)
			old.exec(t, `INSERT INTO query (id, ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule,
				answer_ip, duration_ms, note) VALUES
				(2, 10, 1, '192.0.2.1', 'a.example', 1, 'allowed', 1, 0, NULL, '', '198.51.100.1', 7, ''),
				(3, 11, NULL, '192.0.2.2', 'b.example', 28, 'allowed', 0, 3, 4, 'example', '', 8, 'paused'),
				(5, 12, 1, '192.0.2.1', 'c.example', 65, 'ad_blocked', 0, 0, 6, 'c.example', '', 9, 'rewritten'),
				(8, 13, 1, '192.0.2.1', 'd.example', 1, 'allowed', 0, 0, NULL, '', '', 1, ''),
				(9, 14, 1, '192.0.2.1', 'e.example', 1, 'allowed', 0, 0, NULL, '', '', 1, '')`)
			old.exec(t, tc.delete)
			const log = `SELECT id, ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule, answer_ip,
				duration_ms, note FROM query ORDER BY id`
			before := old.rows(t, log)
			if len(before) != tc.left {
				t.Fatalf("%d rows before, want %d", len(before), tc.left)
			}
			if err := old.DB.Close(); err != nil {
				t.Fatal(err)
			}

			st := open(t, path)
			if got := st.rows(t, log); !slices.Equal(got, before) {
				t.Errorf("query\n got %v\nwant %v", got, before)
			}
			const addNote = `INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms, note)
				VALUES (20, 1, '192.0.2.1', 'new.example', 1, 'allowed', 0, 0, 1, ?)`
			st.exec(t, addNote, NoteSafeSearch)
			st.refused(t, sqlite3.CONSTRAINT_CHECK, addNote, "other")
			for query, want := range map[string][]string{
				`SELECT id, note FROM query WHERE ts = 20`:                      {"[10 safesearch]"},
				`SELECT name FROM sqlite_sequence WHERE name LIKE 'query%'`:     {"[query]"},
				`SELECT id, name, safe_search, youtube FROM policy ORDER BY id`: {"[1 Default 0 ]", "[2 Kids 0 ]"},
				`SELECT name FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'query' ORDER BY name`: {
					"[query_device_ts]", "[query_ts]",
				},
			} {
				if got := st.rows(t, query); !slices.Equal(got, want) {
					t.Errorf("%s = %v, want %v", query, got, want)
				}
			}

			// The rebuilt log still lets go of a deleted device.
			st.exec(t, `DELETE FROM device WHERE id = 1`)
			if got := st.rows(t, `SELECT count(*) FROM query WHERE device_id IS NOT NULL`); !slices.Equal(got, []string{"[0]"}) {
				t.Errorf("queries of the deleted device = %v, want [[0]]", got)
			}

			const (
				setSafeSearch = `UPDATE policy SET safe_search = ? WHERE id = 2`
				setYouTube    = `UPDATE policy SET youtube = ? WHERE id = 2`
			)
			for _, v := range []int{1, 0} {
				st.exec(t, setSafeSearch, v)
			}
			st.refused(t, sqlite3.CONSTRAINT_CHECK, setSafeSearch, 2)
			for _, v := range []string{"moderate", "strict", ""} {
				st.exec(t, setYouTube, v)
			}
			st.refused(t, sqlite3.CONSTRAINT_CHECK, setYouTube, "other")
		})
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
	st.exec(t, `INSERT INTO list (id, url, class) VALUES (1, 'https://lists.example/1', 'ads')`)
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

// The constants and the CHECK constraints spell the same values.
func TestEnumerations(t *testing.T) {
	st := fresh(t)
	st.exec(t, addDevice, 1)
	st.exec(t, `INSERT INTO channel (id, name, url_enc) VALUES (1, 'c', x'00')`)
	signalKinds := []string{SignalNewDestination, SignalBeacon, SignalNXBurst, SignalLookupData, SignalYoungDestination}
	verdicts := []string{VerdictLikelyHarmless, VerdictUnclear, VerdictLikelyMalicious}
	for _, tc := range []struct {
		query  string
		values []string
	}{
		{`INSERT INTO list (url, class) VALUES (?1, ?1)`, []string{ClassAds, ClassThreat}},
		{`INSERT INTO rule (domain, action) VALUES (?1, ?1)`, []string{ActionAllow, ActionBlock}},
		{`INSERT INTO query_hour (hour, result, cached, count) VALUES (1, ?, 0, 1)`,
			[]string{ResultAllowed, ResultAdBlocked, ResultThreatBlocked}},
		{`INSERT INTO stat_hour (hour, kind, key, count) VALUES (1, ?, '', 1)`, StatKinds},
		{`INSERT INTO query (ts, client_ip, name, qtype, result, cached, rcode, duration_ms, note)
			VALUES (1, '192.0.2.1', 'a.example', 1, 'allowed', 0, 0, 1, ?)`, []string{"", NotePaused, NoteRewritten, NoteSafeSearch}},
		{`INSERT INTO incident (device_id, indicator, kind, class, state, count, first_seen, last_seen)
			VALUES (1, 'kind ' || ?1, ?1, 'threat', 'open', 1, 1, 1)`, []string{IncidentKindList, IncidentKindBehaviour}},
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
	for _, v := range []string{ResultAllowed, ResultAdBlocked, ResultThreatBlocked} {
		st.exec(t, addQuery, 1, v)
	}
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addQuery, 1, "other")
	for _, v := range []string{ClassAds, ClassThreat} {
		st.exec(t, addIncident, 1, v, v, IncidentOpen)
		st.exec(t, addIncident, 1, v, v, IncidentResolved)
	}
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addIncident, 1, "x", "other", IncidentOpen)
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addIncident, 1, "x", ClassAds, "other")
	for _, v := range []string{DeliveryPending, DeliverySent, DeliveryFailed} {
		st.exec(t, addDelivery, nil, DeliveryIncident, v)
		st.exec(t, addDelivery, nil, DeliveryStaleList, v)
		st.exec(t, addDelivery, nil, DeliveryDigest, v)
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
	st.exec(t, addSignal, 1, SignalBeacon, "a.example", SignalOpen)
	st.exec(t, addNormal, 1, SignalBeacon, "a.example", NormalOwner)
	st.exec(t, `DELETE FROM device WHERE id = 1`)
	for query, want := range map[string]int{
		`SELECT count(*) FROM device WHERE same_as IS NULL`:  1,
		`SELECT count(*) FROM device_mac`:                    0,
		`SELECT count(*) FROM device_claim`:                  0,
		`SELECT count(*) FROM device_domain`:                 0,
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

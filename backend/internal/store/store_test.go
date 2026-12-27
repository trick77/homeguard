package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ncruces/go-sqlite3"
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
)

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

// The constants and the CHECK constraints spell the same values.
func TestEnumerations(t *testing.T) {
	st := fresh(t)
	st.exec(t, addDevice, 1)
	st.exec(t, `INSERT INTO channel (id, name, url_enc) VALUES (1, 'c', x'00')`)
	for _, tc := range []struct {
		query  string
		values []string
	}{
		{`INSERT INTO list (url, class) VALUES (?1, ?1)`, []string{ClassAds, ClassThreat}},
		{`INSERT INTO rule (domain, action) VALUES (?1, ?1)`, []string{ActionAllow, ActionBlock}},
		{`INSERT INTO query_hour (hour, result, cached, count) VALUES (1, ?, 0, 1)`,
			[]string{ResultAllowed, ResultAdBlocked, ResultThreatBlocked}},
	} {
		for _, v := range tc.values {
			st.exec(t, tc.query, v)
		}
		st.refused(t, sqlite3.CONSTRAINT_CHECK, tc.query, "other")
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
	}
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addDelivery, nil, "other", DeliveryPending)
	st.refused(t, sqlite3.CONSTRAINT_CHECK, addDelivery, nil, DeliveryIncident, "other")
}

// A deleted device takes its addresses, incidents and their deliveries along; its queries stay, without it.
func TestDeleteDevice(t *testing.T) {
	st := fresh(t)
	st.exec(t, addDevice, 1)
	st.exec(t, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.0.2.1', 1, 1)`)
	st.exec(t, `INSERT INTO channel (id, name, url_enc) VALUES (1, 'c', x'00')`)
	st.exec(t, addIncident, 1, "bad.example", ClassThreat, IncidentOpen)
	st.exec(t, `INSERT INTO delivery (incident_id, kind, channel_id, title, body, state, created_at, next_at)
		SELECT id, 'incident', 1, '', '', 'pending', 1, 1 FROM incident`)
	st.exec(t, addQuery, 1, ResultAllowed)
	st.exec(t, `DELETE FROM device`)
	for query, want := range map[string]int{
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

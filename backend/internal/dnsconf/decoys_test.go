package dnsconf

import (
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/store"
)

func (f *fixture) decoy(name string) Decoy {
	f.t.Helper()
	d, err := f.AddDecoy(f.t.Context(), name)
	f.ok(err)
	return d
}

// handed returns a Conf on the same database and what it hands on.
func (f *fixture) handed() (*Conf, *[][]string) {
	var got [][]string
	return New(Options{
		DB: f.db, Log: slog.New(slog.DiscardHandler), Upstreams: parseAll(f.t, "192.0.2.1"),
		OnDecoys: func(names []string) { got = append(got, names) },
	}), &got
}

func TestDecoys_handedOn(t *testing.T) {
	f := newFixture(t)
	c, got := f.handed()
	f.ok(c.Start(t.Context()))
	b, err := c.AddDecoy(t.Context(), "b.example")
	f.ok(err)
	a, err := c.AddDecoy(t.Context(), "a.example")
	f.ok(err)
	ds, err := c.Decoys(t.Context())
	f.ok(err)
	same(t, ds, []Decoy{a, b})
	f.ok(c.RemoveDecoy(t.Context(), b.ID))
	if err := c.RemoveDecoy(t.Context(), b.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
	if _, err := c.AddDecoy(t.Context(), "a.example"); err == nil {
		t.Error("added twice")
	}
	same(t, *got, [][]string{{}, {"b.example"}, {"a.example", "b.example"}, {"a.example"}})

	again, got := f.handed()
	f.ok(again.Start(t.Context()))
	same(t, *got, [][]string{{"a.example"}})
}

func TestAddDecoy_forms(t *testing.T) {
	f := newFixture(t)
	for in, want := range map[string]string{
		" Admin-Backup.Example. ": "admin-backup.example",
		"nas":                     "nas",
		"_vault.home.arpa":        "_vault.home.arpa",
		"mine.blogspot.com":       "mine.blogspot.com",
	} {
		if d := f.decoy(in); d.ID == 0 || d.Name != want {
			t.Errorf("%q = %+v, want %q", in, d, want)
		}
	}
}

func TestAddDecoy_refused(t *testing.T) {
	f := newFixture(t)
	f.decoy("trap.example")
	f.add("exact.example", "192.0.2.1")
	f.add("*.wild.example", "192.0.2.1")
	f.exec(`INSERT INTO device (id, first_seen, last_seen) VALUES (1, 1, 1), (2, 1, 1)`)
	f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen) VALUES
		(1, 'one.test', 1, 1), (1, 'a.two.test', 1, 1), (1, 'b.two.test', 1, 1), (2, 'two.test', 1, 1),
		(1, 'a-b.test', 1, 1)`)
	for i, q := range []struct {
		device any
		name   string
	}{
		{1, "printer.home.arpa"}, {2, "printer.home.arpa"}, {2, "a.nas.home.arpa"}, {1, "www.shop.test"},
		{2, "x.two.test"}, {1, "c-d.home.arpa"}, {nil, "gone.home.arpa"},
	} {
		f.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms)
			VALUES (?, ?, '192.0.2.9', ?, 1, 'allowed', 0, 0, 1)`, i, q.device, q.name)
	}
	for _, c := range []struct{ name, want string }{
		{"", "is not a name"},
		{"a b.example", "is not a name"},
		{"*.example", "is not a name"},
		{"192.168.1.5", "is not a name"},
		{"com", "public suffix"},
		{"Co.UK.", "public suffix"},
		{"blogspot.com", "public suffix"},
		{"TRAP.example", "already"},
		{"www.trap.example", "covers"},
		{"example", "would cover"},
		{"exact.example", "rewrite of exact.example"},
		{"wild.example", "rewrite of *.wild.example"},
		{"a.wild.example", "rewrite of *.wild.example"},
		{"one.test", "1 device uses one.test"},
		{"two.test", "2 devices use two.test"}, // either by its profile, one by the log as well
		// Only the log knows whole names, and local ones.
		{"printer.home.arpa", "2 devices use printer.home.arpa"},
		{"nas.home.arpa", "1 device uses nas.home.arpa"},
		{"www.shop.test", "1 device uses www.shop.test"},
		{"int.lab.test", "local domain int.lab.test"},
		{"lab.test", "local domain int.lab.test"},
	} {
		if _, err := f.AddDecoy(t.Context(), c.name); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.name, err, c.want)
		}
	}
	ds, err := f.Decoys(t.Context())
	f.ok(err)
	same(t, len(ds), 1)
	// Close to those refused, and fine.
	for _, name := range []string{
		"a_b.test", "wo.test", "below.exact.example", "nottrap.example", "c_d.home.arpa", "rinter.home.arpa",
		"gone.home.arpa", "vault.int.lab.test", "t.lab.test",
	} {
		f.decoy(name)
	}
}

func TestAddDecoy_againAfterAHit(t *testing.T) {
	f := newFixture(t)
	f.exec(`INSERT INTO device (id, first_seen, last_seen) VALUES (1, 1, 1)`)
	asked := func(ts int, name, result, note string) {
		f.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms, note)
			VALUES (?, 1, '192.0.2.9', ?, 1, ?, 0, 0, 1, ?)`, ts, name, result, note)
	}
	d := f.decoy("trap.example")
	asked(1, "trap.example", store.ResultThreatBlocked, store.NoteDecoy)
	asked(2, "www.trap.example", store.ResultAllowed, store.NoteDecoy) // during a pause
	f.ok(f.RemoveDecoy(t.Context(), d.ID))
	d = f.decoy("trap.example")
	f.ok(f.RemoveDecoy(t.Context(), d.ID))

	asked(3, "trap.example", store.ResultAllowed, "") // while it was none
	if _, err := f.AddDecoy(t.Context(), "trap.example"); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "1 device uses") {
		t.Errorf("got %v", err)
	}
}

func TestAddDecoy_limit(t *testing.T) {
	f := newFixture(t)
	for i := range maxDecoys {
		f.decoy(fmt.Sprintf("h%d.example", i))
	}
	if _, err := f.AddDecoy(t.Context(), "more.example"); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "at most 100") {
		t.Errorf("got %v", err)
	}
}

func TestAddRewrite_ofADecoy(t *testing.T) {
	f := newFixture(t)
	d := f.decoy("trap.lab.example")
	for _, domain := range []string{"trap.lab.example", "www.trap.lab.example", "*.trap.lab.example", "*.lab.example"} {
		if _, err := f.AddRewrite(t.Context(), domain, "192.0.2.1"); !errors.Is(err, ErrInvalid) ||
			!strings.Contains(err.Error(), "decoy") {
			t.Errorf("%s: got %v", domain, err)
		}
	}
	f.add("lab.example", "192.0.2.1")
	f.add("nottrap.lab.example", "trap.lab.example")
	f.ok(f.RemoveDecoy(t.Context(), d.ID))
	f.add("*.lab.example", "192.0.2.1")
}

func TestRestore_decoys(t *testing.T) {
	from, to := newFixture(t), newFixture(t)
	from.ok(from.Start(t.Context()))
	to.ok(to.Start(t.Context()))
	from.decoy("nas")
	from.decoy("trap.example")
	kept := to.decoy("nas")
	to.decoy("gone.example")
	// Devices may have used one since the backup.
	to.exec(`INSERT INTO device (id, first_seen, last_seen) VALUES (1, 1, 1)`)
	to.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen) VALUES (1, 'trap.example', 1, 1)`)
	b := from.backup()
	to.restore(b)
	if got := to.backup(); !reflect.DeepEqual(got, b) {
		t.Errorf("backup = %+v, want %+v", got, b)
	}
	ds, err := to.Decoys(t.Context())
	to.ok(err)
	if len(ds) != 2 || ds[0] != kept || ds[1].Name != "trap.example" {
		t.Errorf("decoys = %+v, want the one that was there under its id", ds)
	}

	c, got := to.handed()
	to.ok(c.AfterRestore(t.Context()))
	same(t, *got, [][]string{{"nas", "trap.example"}})

	b.Decoys = nil // a file from before there were any
	to.restore(b)
	ds, err = to.Decoys(t.Context())
	to.ok(err)
	same(t, ds, []Decoy{})
}

func TestRestore_decoyOfALocalDomain(t *testing.T) {
	f := newFixture(t)
	f.ok(f.Start(t.Context()))
	b := f.backup()
	for _, name := range []string{"int.lab.test", "lab.test"} {
		b.Decoys = []string{"trap.example", name}
		c, err := CheckBackup(b)
		f.ok(err)
		tx, err := f.db.BeginTx(t.Context(), nil)
		f.ok(err)
		err = f.RestoreTx(t.Context(), tx, c)
		f.ok(tx.Rollback())
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), fmt.Sprintf("decoy name %q", name)) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	b.Decoys = []string{"vault.int.lab.test"}
	f.restore(b)
}

func TestCheckBackup_decoys(t *testing.T) {
	f := newFixture(t)
	f.ok(f.Start(t.Context()))
	f.add("nas.example", "192.0.2.1")
	b := f.backup()
	for _, decoys := range [][]string{
		{"a b"}, {"192.168.1.5"}, {"com"}, {"trap.example", "Trap.example."}, {"trap.example", "www.trap.example"},
		{"nas.example"},
	} {
		b.Decoys = decoys
		if _, err := CheckBackup(b); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "decoy name") {
			t.Errorf("%q: got %v", decoys, err)
		}
	}
}

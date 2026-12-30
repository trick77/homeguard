package silent

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/neigh"
	"github.com/trick77/homeguard/internal/store"
)

const (
	asker   = "02:00:00:00:00:01"
	printer = "02:00:00:00:00:02"
	host    = "02:00:00:00:00:03"
	modem   = "02:00:00:00:00:04"

	lan, wan = 2, 3
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

type fixture struct {
	*Watcher
	t      *testing.T
	now    time.Time
	table  []neigh.Neighbour
	names  map[string]string // by address
	ptrErr error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{t: t, now: t0, names: map[string]string{}, table: []neigh.Neighbour{
		at("192.0.2.1", asker, lan), at("192.0.2.2", printer, lan), at("192.0.2.3", host, lan), at("198.51.100.1", modem, wan),
	}}
	f.Watcher = New(Options{
		DB: st.DB, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return f.now },
		Neighbours: func() ([]neigh.Neighbour, error) { return f.table, nil },
		Own:        func() ([]string, error) { return []string{host}, nil },
		PTR: func(_ context.Context, ip netip.Addr) (string, bool, error) {
			name, ok := f.names[ip.String()]
			return name, ok, f.ptrErr
		},
	})
	f.exec(`INSERT INTO device (id, mac, name, first_seen, last_seen) VALUES (1, ?, 'laptop', 1, 1)`, asker)
	f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES (?, 1, 1, 1, 'seen')`, asker)
	return f
}

func at(ip, mac string, iface int) neigh.Neighbour {
	return neigh.Neighbour{IP: netip.MustParseAddr(ip), MAC: mac, Interface: iface, Online: true}
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.opt.DB.ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatal(err)
	}
}

// asks has a device ask now, under one of its MACs.
func (f *fixture) asks(mac string) {
	f.t.Helper()
	f.exec(`UPDATE device_mac SET last_seen = ? WHERE mac = ?`, f.now.UnixMilli(), mac)
	f.exec(`UPDATE device SET last_seen = ? WHERE id = (SELECT device_id FROM device_mac WHERE mac = ?)`,
		f.now.UnixMilli(), mac)
}

// pass lets time go by, with a look every half an hour in which the asker asks.
func (f *fixture) pass(d time.Duration) {
	f.t.Helper()
	const step = 30 * time.Minute
	for end := f.now.Add(d); ; f.now = f.now.Add(step) {
		f.asks(asker)
		if err := f.look(f.t.Context()); err != nil {
			f.t.Fatal(err)
		}
		if !f.now.Before(end) {
			return
		}
	}
}

func (f *fixture) want(macs ...string) []Device {
	f.t.Helper()
	ds, err := f.List(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	var got []string
	for _, d := range ds {
		got = append(got, d.MAC)
	}
	if !slices.Equal(got, macs) {
		f.t.Errorf("silent at %s: %v, want %v", f.now.Sub(t0), got, macs)
	}
	return ds
}

func TestLook(t *testing.T) {
	f := newFixture(t)
	f.names["192.0.2.2"] = "printer.lan"
	f.pass(silentAfter - 30*time.Minute)
	f.want()
	f.pass(30 * time.Minute)
	got := f.want(printer) // neither the host nor the modem behind the other interface
	want := Device{MAC: printer, IP: "192.0.2.2", Name: "printer.lan", FirstSeen: t0, LastSeen: f.now}
	if len(got) == 1 {
		d := got[0]
		d.FirstSeen, d.LastSeen = d.FirstSeen.UTC(), d.LastSeen.UTC()
		if d != want {
			t.Errorf("got %+v, want %+v", d, want)
		}
	}

	f.ptrErr = errors.New("no answer")
	f.pass(0)
	if d := f.want(printer); len(d) == 1 && d[0].Name != "printer.lan" {
		t.Errorf("the name is lost: %q", d[0].Name)
	}
}

func TestLook_noLongerAsks(t *testing.T) {
	f := newFixture(t)
	f.exec(`INSERT INTO device (id, mac, name, first_seen, last_seen) VALUES (2, ?, 'tv', 1, 1)`, printer)
	f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES (?, 2, 1, 1, 'seen')`, printer)
	f.pass(20 * time.Hour)
	f.asks(printer)
	asked := f.now
	f.pass(silentAfter - 30*time.Minute)
	f.want()
	f.pass(30 * time.Minute)
	if d := f.want(printer); len(d) == 1 && (d[0].Name != "tv" || !d[0].AskedAt.Equal(asked)) {
		t.Errorf("got %+v, want tv, asked at %s", d[0], asked)
	}
	f.asks(printer)
	f.want()
}

// Two MACs of one device: that one of them asks is enough.
func TestLook_asksUnderAnotherMAC(t *testing.T) {
	f := newFixture(t)
	f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES (?, 1, 1, 1, 'owner')`, printer)
	f.pass(2 * silentAfter)
	f.want()
}

// Where nobody asks there is no home network: behind a forwarder all questions come from one address.
func TestLook_nobodyAsks(t *testing.T) {
	f := newFixture(t)
	for range 60 {
		if err := f.look(t.Context()); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(30 * time.Minute)
	}
	f.want()
}

func TestLook_offline(t *testing.T) {
	f := newFixture(t)
	f.table[1].Online = false
	f.pass(2 * silentAfter)
	f.want()

	f.table[1].Online = true
	f.pass(silentAfter)
	f.want(printer)
	if err := f.SetExpected(t.Context(), printer, true); err != nil {
		t.Fatal(err)
	}
	f.table[1].Online = false
	f.pass(shownFor)
	f.want(printer)
	f.pass(30 * time.Minute)
	f.want()
	// Forgotten after a while, unless the owner said something.
	f.pass(keepFor)
	f.table[1].Online = true
	f.pass(0)
	f.want()
	f.pass(silentAfter)
	if d := f.want(printer); len(d) == 1 && !d[0].Expected {
		t.Error("what the owner said is lost")
	}
}

func TestLook_forgets(t *testing.T) {
	f := newFixture(t)
	f.pass(silentAfter)
	f.want(printer)
	f.table[1].Online = false
	f.pass(keepFor + time.Hour)
	f.table[1].Online = true
	f.pass(0)
	f.want()
}

// What was asked while homeguard was off is not known, so the time begins anew.
func TestLook_afterAGap(t *testing.T) {
	for what, gap := range map[string]time.Duration{"off": 3 * maxGap, "clock set back": -3 * maxGap} {
		t.Run(what, func(t *testing.T) {
			f := newFixture(t)
			f.pass(silentAfter + time.Hour)
			f.want(printer)
			f.now = f.now.Add(gap)
			f.pass(0)
			f.want()
			f.pass(silentAfter)
			f.want(printer)
		})
	}
}

// A home that is empty by day was looked at all the same.
func TestLook_emptyHome(t *testing.T) {
	f := newFixture(t)
	f.pass(14 * time.Hour)
	table := f.table
	f.table = nil
	f.pass(10 * time.Hour)
	f.want()
	f.table = table
	f.pass(0)
	f.want(printer)
}

// A guest who was here for a moment days ago has not been around since.
func TestLook_comesBack(t *testing.T) {
	f := newFixture(t)
	f.pass(30 * time.Minute)
	f.table[1].Online = false
	f.pass(3 * 24 * time.Hour)
	f.table[1].Online = true
	f.pass(silentAfter - 30*time.Minute)
	f.want()
	f.pass(30 * time.Minute)
	f.want(printer)
}

// One that left before the clock was set back must neither count as online until then nor hold up the others.
func TestLook_clockSetBackWhileAway(t *testing.T) {
	const guest = "02:00:00:00:00:09"
	f := newFixture(t)
	f.table = append(f.table, at("192.0.2.9", guest, lan))
	f.pass(silentAfter)
	f.want(printer, guest)
	f.table = f.table[:len(f.table)-1]
	f.now = f.now.Add(-30 * 24 * time.Hour)
	f.pass(0)
	f.want()
	f.pass(silentAfter)
	f.want(printer)
}

// The address of one that left may be somebody else's.
func TestLook_nameOfAnAddressGivenAway(t *testing.T) {
	f := newFixture(t)
	f.names["192.0.2.2"] = "printer.lan"
	f.pass(silentAfter)
	f.table[1].MAC = "02:00:00:00:00:09"
	f.names["192.0.2.2"] = "laptop.lan"
	f.pass(30 * time.Minute)
	if d := f.want(printer); len(d) == 1 && d[0].Name != "printer.lan" {
		t.Errorf("name %q", d[0].Name)
	}
}

func TestLook_lowestAddress(t *testing.T) {
	f := newFixture(t)
	f.table = append(f.table, at("2001:db8::2", printer, lan), at("192.0.2.200", printer, lan))
	slices.Reverse(f.table)
	f.pass(silentAfter)
	if d := f.want(printer); len(d) == 1 && d[0].IP != "192.0.2.2" {
		t.Errorf("address %s", d[0].IP)
	}
}

func TestSetExpected(t *testing.T) {
	f := newFixture(t)
	f.table = append(f.table, at("192.0.2.9", "02:00:00:00:00:09", lan))
	f.pass(silentAfter)
	f.want(printer, "02:00:00:00:00:09")
	if err := f.SetExpected(t.Context(), printer, true); err != nil {
		t.Fatal(err)
	}
	if d := f.want("02:00:00:00:00:09", printer); len(d) == 2 && (d[0].Expected || !d[1].Expected) {
		t.Errorf("got %+v", d)
	}
	if err := f.SetExpected(t.Context(), printer, false); err != nil {
		t.Fatal(err)
	}
	f.want(printer, "02:00:00:00:00:09")
	if err := f.SetExpected(t.Context(), modem, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown MAC: %v", err)
	}
}

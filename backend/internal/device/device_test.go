package device

import (
	"context"
	"database/sql"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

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
	// One has it: the address moves there, the old device stays.
	f.macs[ip2] = macA
	if id := f.resolve(ip2, t0); id != a {
		t.Errorf("device = %d, want %d", id, a)
	}
	f.wantMapped(ip2, a)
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
	f.opt.PTR = func(_ context.Context, ip netip.Addr) (string, bool) {
		asked = append(asked, ip)
		return answer, answer != ""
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
	step(later, 2, "printer.example")
	step(later, 2, "printer.example") // a lookup without a name counts as checked
	answer = "other.example"
	step(later.Add(nameAge+time.Second), 3, "other.example")
}

func TestNameDueCancelled(t *testing.T) {
	f := newFixture(t)
	f.resolve(ip1, t0)
	ctx, cancel := context.WithCancel(t.Context())
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool) { cancel(); return "", false }
	if err := f.nameDue(ctx, t0); err == nil {
		t.Error("no error")
	}
	if !query[bool](f, `SELECT name_checked_at IS NULL FROM device`) {
		t.Error("a lookup cut short counts as checked")
	}
}

func TestRun(t *testing.T) {
	f := newFixture(t)
	f.resolve(ip1, t0)
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool) { return "tv.example", true }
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

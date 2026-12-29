package device

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// learned is a device under a MAC that finished learning, with these domains in its profile.
func (f *fixture) learned(ip netip.Addr, mac string, domains ...string) int64 {
	f.t.Helper()
	f.macs[ip] = mac
	id := f.resolve(ip, t0)
	f.exec(`UPDATE device SET learned_at = 1 WHERE id = ?`, id)
	for _, domain := range domains {
		f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries) VALUES (?, ?, 1, 1, 1)`,
			id, domain)
	}
	return id
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

// wantRefused wants the domain a name is refused for, "" for none.
func (f *fixture) wantRefused(ip netip.Addr, name, want string) {
	f.t.Helper()
	if domain, refused := f.Refused(ip, name); domain != want || refused != (want != "") {
		f.t.Errorf("%s from %s: %q, %t, want %q", name, ip, domain, refused, want)
	}
}

// wantFrozen wants "domain source" of what a device may ask for.
func (f *fixture) wantFrozen(id int64, want ...string) {
	f.t.Helper()
	ds, err := f.FrozenDomains(f.t.Context(), id)
	f.must(err)
	var got []string
	for _, d := range ds {
		if d.AddedAt.UnixMilli() <= 0 {
			f.t.Errorf("%s added at %v", d.Domain, d.AddedAt)
		}
		got = append(got, d.Domain+" "+d.Source)
	}
	if !slices.Equal(got, want) {
		f.t.Errorf("frozen domains of %d = %q, want %q", id, got, want)
	}
}

// wantFrozenHeld wants so many frozen MACs and devices in memory.
func (f *fixture) wantFrozenHeld(macs, devices int) {
	f.t.Helper()
	if len(f.frozen.byMAC) != macs || len(f.frozen.byDevice) != devices {
		f.t.Errorf("held: %v, %v, want %d MACs and %d devices", f.frozen.byMAC, f.frozen.byDevice, macs, devices)
	}
}

func TestRefused(t *testing.T) {
	f := newFixture(t)
	id := f.learned(ip1, macA, "known.example", "shop.co.uk")
	f.learned(ip2, macB)
	f.wantRefused(ip1, "new.example", "")
	f.must(f.Freeze(t.Context(), id))
	// Grows on, the snapshot does not.
	f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries) VALUES (?, 'later.example', 1, 1, 1)`, id)
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	for _, f := range []*fixture{f, f.reloaded()} {
		for name, want := range map[string]string{
			"known.example": "", "a.b.known.example": "", "www.shop.co.uk": "",
			"new.example": "new.example", "www.other.co.uk": "other.co.uk", "later.example": "later.example",
			"notknown.example": "notknown.example",
			"nas":              "", "co.uk": "", "1.2.0.192.in-addr.arpa": "", "192.0.2.7": "", "": "",
		} {
			f.wantRefused(ip1, name, want)
			f.wantRefused(mapped, name, want)
			f.wantRefused(ip2, name, "")
		}
		f.wantRefused(netip.Addr{}, "new.example", "")
	}
	f.wantFrozen(id, "known.example snapshot", "shop.co.uk snapshot")
}

func TestRefused_neverByTheAddress(t *testing.T) {
	f := newFixture(t)
	f.must(f.Freeze(t.Context(), f.learned(ip1, macA)))
	f.wantRefused(ip1, "new.example", "new.example")
	delete(f.macs, ip1)
	f.wantRefused(ip1, "new.example", "")
	f.macs[ip1] = macB // the next one to get the address
	f.wantRefused(ip1, "new.example", "")
	f.macs[ip2] = macA // before anything was resolved there
	f.wantRefused(ip2, "new.example", "new.example")
}

func TestRefused_withoutANeighbourTable(t *testing.T) {
	d := New(Options{Log: slog.New(slog.DiscardHandler)})
	if _, refused := d.Refused(ip1, "new.example"); refused {
		t.Error("refused")
	}
}

// The DNS path must not wait for the database work Devices.mu is held over.
func TestRefused_doesNotWait(t *testing.T) {
	f := newFixture(t)
	f.must(f.Freeze(t.Context(), f.learned(ip1, macA)))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wantRefused(ip1, "new.example", "new.example") // hangs if it takes the lock
}

func TestRefused_concurrent(t *testing.T) {
	f := newFixture(t)
	id := f.learned(ip1, macA, "known.example")
	f.must(f.Freeze(t.Context(), id))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := errors.Join(f.AllowFrozen(t.Context(), id, "new.example"), f.Freeze(t.Context(), id)); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if _, refused := f.Refused(ip1, "known.example"); refused {
				t.Error("refused its own domain")
			}
		})
	}
	wg.Wait()
	f.wantRefused(ip1, "new.example", "")
}

func TestFreeze_conditions(t *testing.T) {
	var f *fixture
	for _, tc := range []struct {
		name   string
		change func(id int64)
		want   error
	}{
		{"still learning", func(id int64) { f.exec(`UPDATE device SET learned_at = NULL WHERE id = ?`, id) }, ErrLearning},
		{"MAC not visible", func(int64) { delete(f.macs, ip1) }, ErrNoMAC},
		{"another MAC there", func(int64) { f.macs[ip1] = macB }, ErrNoMAC},
		// device.mac alone may come from another installation.
		{"no address", func(id int64) { f.exec(`DELETE FROM device_addr WHERE device_id = ?`, id) }, ErrNoMAC},
		{"nothing missing", func(int64) {}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f = newFixture(t)
			id := f.learned(ip1, macA, "known.example")
			tc.change(id)
			if err := f.Freeze(t.Context(), id); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			visible, err := f.Visible(t.Context())
			f.must(err)
			if want := !errors.Is(tc.want, ErrNoMAC); visible[id] != want {
				t.Errorf("visible = %v, want %t", visible, want)
			}
			if frozen := query[bool](f, `SELECT frozen_at IS NOT NULL FROM device WHERE id = ?`, id); frozen != (tc.want == nil) {
				t.Errorf("frozen = %t", frozen)
			}
		})
	}
	if err := newFixture(t).Freeze(t.Context(), 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
}

func TestFreeze_flushesFirst(t *testing.T) {
	f := newFixture(t)
	id := f.learned(ip1, macA)
	broken := errors.New("disk full")
	f.opt.Flush = func(context.Context) error { return broken }
	if err := f.Freeze(t.Context(), id); !errors.Is(err, broken) {
		t.Errorf("err = %v", err)
	}
	f.wantRefused(ip1, "new.example", "")
	f.opt.Flush = func(context.Context) error {
		f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries) VALUES (?, 'fresh.example', 1, 1, 1)`, id)
		return nil
	}
	f.must(f.Freeze(t.Context(), id))
	f.wantFrozen(id, "fresh.example snapshot")
}

func TestFreeze_twice(t *testing.T) {
	f := newFixture(t)
	id := f.learned(ip1, macA, "known.example")
	f.must(f.Freeze(t.Context(), id))
	f.exec(`UPDATE device SET frozen_at = 7`)
	f.exec(`UPDATE device_domain SET domain = 'later.example'`)
	delete(f.macs, ip1) // says nothing any more
	f.must(f.Freeze(t.Context(), id))
	f.wantFrozen(id, "known.example snapshot")
	if at := query[int64](f, `SELECT frozen_at FROM device`); at != 7 {
		t.Errorf("frozen at %d", at)
	}
}

func TestUnfreeze(t *testing.T) {
	f := newFixture(t)
	id := f.learned(ip1, macA, "known.example")
	f.must(f.Freeze(t.Context(), id))
	f.must(f.Unfreeze(t.Context(), id))
	f.must(f.Unfreeze(t.Context(), id))
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantRefused(ip1, "new.example", "")
		f.wantFrozenHeld(0, 0)
	}
	f.wantFrozen(id)
	if err := f.Unfreeze(t.Context(), 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
}

func TestFrozenDomains_changed(t *testing.T) {
	f := newFixture(t)
	id := f.learned(ip1, macA, "known.example")
	if err := f.AllowFrozen(t.Context(), id, "new.example"); !errors.Is(err, ErrNotFrozen) {
		t.Errorf("not frozen: %v", err)
	}
	f.must(f.Freeze(t.Context(), id))
	before := f.frozen.byMAC[macA].domains
	for _, name := range []string{"WWW.New.Example.", "new.example", "known.example"} {
		f.must(f.AllowFrozen(t.Context(), id, name))
	}
	if len(before) != 1 {
		t.Errorf("a set in use was changed: %v", before)
	}
	f.wantFrozen(id, "known.example snapshot", "new.example owner")
	f.wantRefused(ip1, "cdn.new.example", "")

	f.must(f.RemoveFrozen(t.Context(), id, "known.example"))
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantRefused(ip1, "www.known.example", "known.example")
		f.wantRefused(ip1, "new.example", "")
	}
	f.must(f.RemoveFrozen(t.Context(), id, "new.example"))
	for _, f := range []*fixture{f, f.reloaded()} { // frozen to nothing is not unfrozen
		f.wantRefused(ip1, "new.example", "new.example")
	}

	for _, name := range []string{"", "nas", "co.uk", "192.0.2.1", "a b.example"} {
		if err := f.AllowFrozen(t.Context(), id, name); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", name, err)
		}
	}
	_, noDevice := f.FrozenDomains(t.Context(), 99)
	for _, err := range []error{
		noDevice, f.AllowFrozen(t.Context(), 99, "new.example"), f.RemoveFrozen(t.Context(), id, "new.example"),
		f.RemoveFrozen(t.Context(), 99, "new.example"),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("err = %v", err)
		}
	}
}

// One that a backup froze by its address is held to it as soon as it shows a MAC.
func TestFrozen_newMAC(t *testing.T) {
	f := newFixture(t)
	id := f.resolve(ip1, t0)
	f.exec(`UPDATE device SET frozen_at = 1`)
	f.must(f.Load(t.Context()))
	f.wantRefused(ip1, "new.example", "")
	f.macs[ip1] = macA
	if got := f.resolve(ip1, t0); got != id {
		t.Fatalf("device = %d, want %d", got, id)
	}
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantRefused(ip1, "new.example", "new.example")
		f.wantFrozenHeld(1, 1)
	}
}

func TestFrozen_merge(t *testing.T) {
	for _, tc := range []struct {
		name          string
		fromIs, toIs  bool
		refused       string // of what only from knew
		macs, devices int
	}{
		{"both", true, true, "from.example", 2, 1},
		{"only the one that stays", false, true, "from.example", 2, 1},
		{"only the one that goes", true, false, "", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			from, to := f.learned(ip1, macA, "from.example"), f.learned(ip2, macB, "to.example")
			if tc.fromIs {
				f.must(f.Freeze(t.Context(), from))
			}
			if tc.toIs {
				f.must(f.Freeze(t.Context(), to))
			}
			f.merge(from, to, JoinedOwner)
			for _, f := range []*fixture{f, f.reloaded()} {
				for _, ip := range []netip.Addr{ip1, ip2} { // under either MAC
					f.wantRefused(ip, "from.example", tc.refused)
					f.wantRefused(ip, "to.example", "")
				}
				f.wantFrozenHeld(tc.macs, tc.devices)
			}
			if n := query[int](f, `SELECT count(*) FROM frozen_domain WHERE device_id = ?`, from); n != 0 {
				t.Errorf("%d domains of the merged one left", n)
			}
		})
	}
}

func TestFrozen_deletedDevice(t *testing.T) {
	f := newFixture(t)
	id := f.learned(ip1, macA)
	f.must(f.Freeze(t.Context(), id))
	f.must(f.Remove(t.Context(), id))
	f.wantFrozenHeld(0, 0)
	f.resolve(ip1, t0) // a new device under the MAC
	f.wantRefused(ip1, "new.example", "")
}

// Whichever of the two is frozen, a name must neither lift that nor hand it on.
func TestMatch_neverMergesAFrozenDevice(t *testing.T) {
	for _, frozenIsNew := range []bool{false, true} {
		f := newMatchFixture(t)
		first := t0.Add(48 * time.Hour)
		known := f.knownDevice(ip1, macA, "camera-7f.lan", t0)
		f.macs[ip2], f.ptr[ip2] = macB, "camera-7f.lan"
		newer := f.resolve(ip2, first)
		id := known
		if frozenIsNew {
			id = newer
		}
		f.exec(`UPDATE device SET learned_at = 1`)
		f.must(f.Freeze(t.Context(), id))
		f.nameRound(first.Add(quietFor))
		f.wantDevices(2)
		f.wantSameAs(newer, known)
	}
}

func TestBackup_frozen(t *testing.T) {
	f := restoreFixture(t)
	id, empty := f.learned(ip1, macA, "b.example", "a.example"), f.learned(ip2, macB)
	f.must(f.Freeze(t.Context(), id))
	f.must(f.AllowFrozen(t.Context(), id, "c.example"))
	f.must(f.Freeze(t.Context(), empty))
	want := f.backup()
	if len(want) != 2 || want[0].Frozen == nil || want[1].Frozen == nil || want[0].Policy != "Default" ||
		!slices.Equal(*want[0].Frozen, []string{"a.example", "b.example", "c.example"}) || len(*want[1].Frozen) != 0 {
		t.Fatalf("devices = %+v", want)
	}
	file, err := json.Marshal(want)
	f.must(err)

	// Somewhere else, where neither was ever seen and a third one is frozen.
	other := restoreFixture(t)
	const macC = "02:00:00:00:00:0c"
	ip3 := netip.MustParseAddr("192.0.2.3")
	third := other.learned(ip3, macC, "third.example")
	other.must(other.Freeze(t.Context(), third))
	var bs []Backup
	other.must(json.Unmarshal(file, &bs))
	other.restore(bs...)
	if got := other.backup(); !reflect.DeepEqual(got, want) {
		t.Errorf("devices = %+v, want %+v", got, want)
	}
	other.wantRefused(ip3, "new.example", "")
	other.wantRefused(ip1, "new.example", "") // its MAC is not visible
	other.macs[ip1], other.macs[ip2] = macA, macB
	other.wantRefused(ip1, "new.example", "new.example")
	other.wantRefused(ip1, "www.a.example", "")
	other.wantRefused(ip2, "a.example", "a.example")
	other.wantFrozenHeld(2, 2)
}

// What is one device in the file may be two here: under neither MAC may it get out.
func TestRestore_freezesAllItIsHere(t *testing.T) {
	f := restoreFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macB
	f.resolve(ip1, t0)
	f.resolve(ip2, t0)
	f.restore(Backup{MACs: []string{macA, macB}, Policy: "Default", Frozen: &[]string{"a.example"}})
	for _, ip := range []netip.Addr{ip1, ip2} {
		f.wantRefused(ip, "new.example", "new.example")
		f.wantRefused(ip, "a.example", "")
	}
}

// A file from before devices could be frozen.
func TestBackup_oldFileWithoutFrozen(t *testing.T) {
	f := restoreFixture(t)
	f.must(f.Freeze(t.Context(), f.learned(ip1, macA)))
	var file []Backup
	f.must(json.Unmarshal([]byte(`[{"macs":["`+macA+`"],"addresses":[],"name":"TV","nameOwner":true,"policy":"Kids"}]`), &file))
	f.restore(file...)
	f.wantRefused(ip1, "new.example", "")
	bs := f.backup()
	if len(bs) != 1 || bs[0].Name != "TV" || bs[0].Frozen != nil {
		t.Errorf("devices = %+v", bs)
	}
	out, err := json.Marshal(bs)
	f.must(err)
	if strings.Contains(string(out), "frozen") {
		t.Errorf("written: %s", out)
	}
}

func TestCheckBackup_frozenDomains(t *testing.T) {
	check := func(domains ...string) ([]Backup, error) {
		return CheckBackup([]Backup{{MACs: []string{macA}, Policy: "Kids", Frozen: &domains}}, func(string) bool { return true })
	}
	// What cannot be used is left out, the rest of the file counts.
	got, err := check("WWW.A.Example.", "", "nas", "com", "a b.example", `x\032y.example`, "b.example")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a.example", "b.example"}; !slices.Equal(*got[0].Frozen, want) {
		t.Errorf("domains = %q, want %q", *got[0].Frozen, want)
	}
	if got, err = check("nas"); err != nil || got[0].Frozen == nil || len(*got[0].Frozen) != 0 {
		t.Errorf("devices = %+v, %v, want one frozen to nothing", got, err)
	}
}

// The profile may hold names with escaped characters. The server that wrote a backup has to take it back.
func TestFreeze_escapedNames(t *testing.T) {
	const escaped = `my\032printer.example`
	f := restoreFixture(t)
	id := f.learned(ip1, macA, escaped, "a.example")
	f.must(f.Freeze(t.Context(), id))
	f.wantFrozen(id, "a.example snapshot")
	if err := f.AllowFrozen(t.Context(), id, escaped); !errors.Is(err, ErrInvalid) {
		t.Errorf("allowed: %v", err)
	}
	// Frozen by a version that took them.
	f.exec(`INSERT INTO frozen_domain (device_id, domain, source, added_at) VALUES (?, ?, 'snapshot', 1)`, id, escaped)
	bs := f.backup()
	if len(bs) != 1 || !slices.Equal(*bs[0].Frozen, []string{"a.example"}) {
		t.Fatalf("devices = %+v", bs)
	}
	f.restore(bs...)
	f.wantFrozen(id, "a.example snapshot")
}

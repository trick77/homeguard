package device

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func (f *fixture) wantBanned(want bool, ips ...netip.Addr) {
	f.t.Helper()
	for _, ip := range ips {
		if got := f.Banned(ip); got != want {
			f.t.Errorf("%s banned = %t, want %t", ip, got, want)
		}
	}
}

// By its MAC, so under every address it has, also one that is new; while it is still learning, too.
func TestBan(t *testing.T) {
	f := newFixture(t)
	ip6, later := netip.MustParseAddr("2001:db8::52"), netip.MustParseAddr("2001:db8::53")
	f.macs[ip1], f.macs[ip6], f.macs[ip2] = macA, macA, macB
	id := f.resolve(ip1, t0)
	f.resolve(ip2, t0)
	f.wantBanned(false, ip1, ip6, ip2)
	f.must(f.Ban(t.Context(), id))
	f.macs[later] = macA
	f.wantBanned(true, ip1, ip6, later)
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantBanned(true, ip1)
		f.wantBanned(false, ip2, netip.Addr{})
		f.wantRefused(ip1, "new.example", "") // it is not frozen
	}
	f.exec(`UPDATE device SET banned_at = 7 WHERE id = ?`, id)
	f.must(f.Ban(t.Context(), id))
	if at := query[int64](f, `SELECT banned_at FROM device WHERE id = ?`, id); at != 7 {
		t.Errorf("banned again at %d", at)
	}
	f.must(f.Unban(t.Context(), id))
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantBanned(false, ip1, ip6, later)
		f.wantFrozenHeld(0, 0)
	}
}

func TestBan_errors(t *testing.T) {
	f := newFixture(t)
	id := f.resolve(ip1, t0)
	if err := f.Ban(t.Context(), id); !errors.Is(err, ErrNoMAC) {
		t.Errorf("without a MAC: %v", err)
	}
	for _, err := range []error{f.Ban(t.Context(), 99), f.Unban(t.Context(), 99)} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("no such device: %v", err)
		}
	}
}

func TestBan_andFreeze(t *testing.T) {
	f := newFixture(t)
	id := f.learned(ip1, macA, "known.example")
	f.must(f.Freeze(t.Context(), id))
	f.must(f.Ban(t.Context(), id))
	f.wantBanned(true, ip1)
	f.must(f.Unban(t.Context(), id))
	f.wantBanned(false, ip1)
	f.wantRefused(ip1, "new.example", "new.example")
	f.wantRefused(ip1, "known.example", "")
	f.must(f.Ban(t.Context(), id))
	f.must(f.Unfreeze(t.Context(), id))
	f.wantBanned(true, ip1)
	f.wantRefused(ip1, "new.example", "")
}

// One that a backup banned by its address is held to it as soon as it shows a MAC.
func TestBanned_newMAC(t *testing.T) {
	f := newFixture(t)
	f.resolve(ip1, t0)
	f.exec(`UPDATE device SET banned_at = 1`)
	f.must(f.Load(t.Context()))
	f.wantBanned(false, ip1)
	f.macs[ip1] = macA
	f.resolve(ip1, t0)
	f.wantBanned(true, ip1)
}

func TestBanned_merge(t *testing.T) {
	for _, toIsBanned := range []bool{false, true} {
		f := newFixture(t)
		f.macs[ip1], f.macs[ip2] = macA, macB
		from, to := f.resolve(ip1, t0), f.resolve(ip2, t0)
		id := from
		if toIsBanned {
			id = to
		}
		f.must(f.Ban(t.Context(), id))
		f.merge(from, to, JoinedOwner)
		for _, f := range []*fixture{f, f.reloaded()} {
			f.wantBanned(toIsBanned, ip1, ip2)
		}
	}
}

func TestBanned_deletedDevice(t *testing.T) {
	f := newFixture(t)
	f.macs[ip1] = macA
	id := f.resolve(ip1, t0)
	f.must(f.Ban(t.Context(), id))
	f.must(f.Remove(t.Context(), id))
	f.wantFrozenHeld(0, 0)
	f.resolve(ip1, t0)
	f.wantBanned(false, ip1)
}

// Whichever of the two is banned, a name must neither lift that nor hand it on.
func TestMatch_neverMergesABannedDevice(t *testing.T) {
	for _, bannedIsNew := range []bool{false, true} {
		f := newMatchFixture(t)
		first := t0.Add(48 * time.Hour)
		known := f.knownDevice(ip1, macA, "camera-7f.lan", t0)
		f.macs[ip2], f.ptr[ip2] = macB, "camera-7f.lan"
		newer := f.resolve(ip2, first)
		id := known
		if bannedIsNew {
			id = newer
		}
		f.must(f.Ban(t.Context(), id))
		f.nameRound(first.Add(quietFor))
		f.wantDevices(2)
		f.wantSameAs(newer, known)
	}
}

func TestBackup_banned(t *testing.T) {
	f := restoreFixture(t)
	f.macs[ip1] = macA
	f.must(f.Ban(t.Context(), f.resolve(ip1, t0)))
	want := f.backup()
	if len(want) != 1 || !want[0].Banned || want[0].Frozen != nil {
		t.Fatalf("devices = %+v", want)
	}

	// Somewhere else, where it is two devices and a third one is banned.
	other := restoreFixture(t)
	ip3 := netip.MustParseAddr("192.0.2.3")
	other.macs[ip1], other.macs[ip2], other.macs[ip3] = macA, macB, "02:00:00:00:00:0c"
	other.resolve(ip1, t0)
	other.resolve(ip2, t0)
	other.must(other.Ban(t.Context(), other.resolve(ip3, t0)))
	b := want[0]
	b.MAC, b.MACs = "", []string{macA, macB}
	other.restore(b)
	other.wantBanned(true, ip1, ip2)
	other.wantBanned(false, ip3)

	// A file from before devices could be banned.
	b.Banned = false
	out, err := json.Marshal(b)
	f.must(err)
	if strings.Contains(string(out), "banned") {
		t.Errorf("written: %s", out)
	}
	other.restore(b)
	other.wantBanned(false, ip1, ip2)

	f.restore(want...)
	if got := f.backup(); !reflect.DeepEqual(got, want) {
		t.Errorf("devices = %+v, want %+v", got, want)
	}
}

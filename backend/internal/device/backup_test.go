package device

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/filter"
)

func (f *fixture) restore(bs ...Backup) (skipped []string) {
	f.t.Helper()
	policies := map[string]int64{"Default": filter.DefaultPolicy, "Kids": 2, "Extra": 3}
	bs, err := CheckBackup(bs, func(name string) bool { return policies[name] != 0 })
	if err != nil {
		f.t.Fatal(err)
	}
	tx, err := f.db.BeginTx(f.t.Context(), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if skipped, err = f.RestoreTx(f.t.Context(), tx, bs, policies); err != nil {
		f.t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
	if err := f.AfterRestore(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
	return skipped
}

func (f *fixture) backup() []Backup {
	f.t.Helper()
	tx, err := f.db.BeginTx(f.t.Context(), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	bs, err := f.Backup(f.t.Context(), tx)
	if err != nil {
		f.t.Fatal(err)
	}
	return bs
}

func restoreFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.exec(`INSERT INTO policy (id, name) VALUES (2, 'Kids'), (3, 'Extra')`)
	return f
}

func TestRestore_findsDevices(t *testing.T) {
	f := restoreFixture(t)
	f.macs[ip1] = macA
	byMAC, byIP := f.resolve(ip1, t0), f.resolve(ip2, t0)
	f.exec(`UPDATE device SET name = 'looked-up' WHERE id = ?`, byIP)

	want := []Backup{
		{MACs: []string{}, Addresses: []string{ip2.String()}, Name: "looked-up", Policy: "Extra"},
		{
			MACs: []string{macA}, MAC: macA, Addresses: []string{ip1.String()}, Name: "Tablet", NameOwner: true,
			Policy: "Kids",
		},
		{MACs: []string{macB}, MAC: macB, Addresses: []string{"192.0.2.9"}, Name: "TV", NameOwner: true, Policy: "Kids"},
	}
	bs := slices.Clone(want)
	bs[0].Name = ""                                           // leaves the name that was looked up here
	bs[2].Addresses = []string{"192.0.2.9", ip1.String()}     // has never been here
	bs[0].Addresses = []string{"192.0.2.77", "2001:db8:0::2"} // found by its second one
	bs[1].Addresses = nil                                     // the MAC counts
	if skipped := f.restore(bs...); skipped != nil {
		t.Errorf("skipped %q", skipped)
	}
	if got := f.backup(); !reflect.DeepEqual(got, want) {
		t.Errorf("devices = %+v, want %+v", got, want)
	}
	if f.Policy(ip1) != 2 || f.Policy(ip2) != 3 {
		t.Errorf("policies = %d, %d", f.Policy(ip1), f.Policy(ip2))
	}
	if f.resolve(ip1, t0) != byMAC || f.resolve(ip2, t0) != byIP {
		t.Error("a device became another one")
	}
	// The new one asks for the first time, from an address nobody knows.
	ip := netip.MustParseAddr("192.0.2.50")
	f.macs[ip] = macB
	if f.Policy(ip) != 2 || query[int](f, `SELECT count(*) FROM device`) != 3 {
		t.Error("the new device is not in its policy")
	}
	if f.resolve(ip, t0); query[int](f, `SELECT count(*) FROM device`) != 3 {
		t.Error("the new device was created twice")
	}
}

func TestRestore_othersFallToTheDefault(t *testing.T) {
	f := restoreFixture(t)
	id := f.resolve(ip1, t0)
	if err := f.SetPolicy(t.Context(), id, 2); err != nil {
		t.Fatal(err)
	}
	if err := f.Rename(t.Context(), id, "Mine"); err != nil {
		t.Fatal(err)
	}
	f.restore([]Backup{}...)
	want := []Backup{{MACs: []string{}, Addresses: []string{ip1.String()}, Name: "Mine", NameOwner: true, Policy: "Default"}}
	if got := f.backup(); f.Policy(ip1) != filter.DefaultPolicy || !reflect.DeepEqual(got, want) {
		t.Errorf("devices = %+v in %d, want %+v", got, f.Policy(ip1), want)
	}
}

// The name that was looked up here stays behind the owner's one, and shows again without it.
func TestRestore_keepsTheAutomaticName(t *testing.T) {
	f := restoreFixture(t)
	id := f.resolve(ip1, t0)
	f.exec(`UPDATE device SET name = 'tv.lan' WHERE id = ?`, id)
	for _, step := range []struct {
		name  string
		owner bool
		want  string
	}{{"TV", true, "TV tv.lan"}, {"Telly", true, "Telly tv.lan"}, {"", false, "tv.lan "}} {
		f.restore(Backup{Addresses: []string{ip1.String()}, Name: step.name, NameOwner: step.owner, Policy: "Kids"})
		if got := query[string](f, `SELECT name || ' ' || auto_name FROM device`); got != step.want {
			t.Errorf("%q restored: name, auto_name = %q, want %q", step.name, got, step.want)
		}
	}
}

// Two addresses that were two devices where the backup was made can be one here.
func TestRestore_twoAreOne(t *testing.T) {
	f := restoreFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macA
	f.resolve(ip1, t0)
	f.resolve(ip2, t0)
	skipped := f.restore(
		Backup{Addresses: []string{ip1.String()}, Policy: "Kids"},
		Backup{Addresses: []string{ip2.String()}, Policy: "Extra"},
	)
	if !slices.Equal(skipped, []string{ip2.String()}) || f.Policy(ip1) != 2 {
		t.Errorf("skipped %q, policy %d", skipped, f.Policy(ip1))
	}
}

// A MAC that is not visible here leads to the device seen last under one of the addresses.
func TestRestore_unknownMACFallsBackToTheAddress(t *testing.T) {
	f := restoreFixture(t)
	f.resolve(ip1, t0)
	last := f.resolve(ip2, t0.Add(time.Hour))
	tablet := Backup{
		MACs: []string{macA}, Addresses: []string{ip1.String(), ip2.String()}, Name: "Tablet", NameOwner: true, Policy: "Kids",
	}
	if skipped := f.restore(tablet); skipped != nil {
		t.Errorf("skipped %q", skipped)
	}
	want := []Backup{{
		MACs: []string{macA}, MAC: macA, Addresses: []string{ip2.String()}, Name: "Tablet", NameOwner: true, Policy: "Kids",
	}}
	if got := f.backup(); !reflect.DeepEqual(got, want) || query[int](f, `SELECT count(*) FROM device`) != 2 {
		t.Errorf("devices = %+v, want %+v", got, want)
	}
	if f.Policy(ip2) != 2 || f.Policy(ip1) != filter.DefaultPolicy || f.resolve(ip2, t0) != last {
		t.Errorf("policies = %d, %d", f.Policy(ip1), f.Policy(ip2))
	}
}

// The MACs of an entry found by its address come along: once they are visible the device is known by them.
func TestBackup_foundByAddressKeepsTheMACs(t *testing.T) {
	const macC = "02:00:00:00:00:0c"
	f := restoreFixture(t)
	other := netip.MustParseAddr("192.0.2.50")
	f.macs[other] = macC
	owner, id := f.resolve(other, t0), f.resolve(ip1, t0)
	f.restore(
		Backup{MACs: []string{macC}, Policy: "Extra"},
		Backup{MACs: []string{macA, macB}, Addresses: []string{ip1.String()}, Name: "Tablet", NameOwner: true, Policy: "Kids"},
	)
	if got := query[string](f, `SELECT group_concat(concat_ws(' ', mac, device_id, first_seen, last_seen, joined), ', '
		ORDER BY mac) FROM device_mac WHERE mac <> ?`, macC); got != fmt.Sprintf("%s %d 0 0 seen, %s %d 0 0 seen", macA, id, macB, id) {
		t.Errorf("MACs = %s", got)
	}
	f.macs[ip2] = macB // from an address nobody knows
	f.wantPolicy(ip2, 2)
	if got := f.resolve(ip2, t0); got != id {
		t.Errorf("device = %d, want %d", got, id)
	}
	f.wantPolicy(other, 3)
	if got := f.resolve(other, t0); got != owner {
		t.Errorf("device = %d, want %d", got, owner)
	}
}

// One device where the backup was made, two here: neither may be left in the default policy.
func TestBackup_macsOnTwoDevices(t *testing.T) {
	const macC = "02:00:00:00:00:0c"
	tablet := Backup{MACs: []string{macA, macB}, Name: "Tablet", NameOwner: true, Policy: "Kids"}
	setup := func(t *testing.T) (f *fixture, first, last int64) {
		f = restoreFixture(t)
		f.macs[ip1], f.macs[ip2] = macA, macB
		return f, f.resolve(ip1, t0), f.resolve(ip2, t0.Add(time.Hour))
	}
	t.Run("both get the policy", func(t *testing.T) {
		f, first, last := setup(t)
		if skipped := f.restore(tablet); skipped != nil {
			t.Errorf("skipped %q", skipped)
		}
		f.wantPolicy(ip1, 2)
		f.wantPolicy(ip2, 2)
		for id, want := range map[int64]string{first: "0", last: "Tablet1"} {
			if got := query[string](f, `SELECT name || name_owner FROM device WHERE id = ?`, id); got != want {
				t.Errorf("name of device %d = %q, want %q", id, got, want)
			}
		}
		f.wantMACs(first, macA+": "+macA+" seen")
		f.wantMACs(last, macB+": "+macB+" seen")
	})
	// The device one entry leads to by its latest MAC is that entry's own, wherever that stands in the file.
	for _, order := range []string{"before", "after"} {
		t.Run("another entry's own, "+order, func(t *testing.T) {
			f, first, _ := setup(t)
			f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES (?, ?, 1, 1, 'owner')`,
				macC, first)
			bs := []Backup{{MACs: []string{macC}, Name: "Phone", NameOwner: true, Policy: "Extra"}, tablet}
			if order == "after" {
				slices.Reverse(bs)
			}
			if skipped := f.restore(bs...); skipped != nil {
				t.Errorf("skipped %q", skipped)
			}
			f.wantPolicy(ip1, 3)
			f.wantPolicy(ip2, 2)
		})
	}
}

// Its address is that of a device with another MAC: only its own MAC could tell it apart.
func TestRestore_reportsWhatNothingLeadsTo(t *testing.T) {
	for _, visible := range []bool{false, true} {
		f := restoreFixture(t)
		f.macs[ip1] = macA
		f.resolve(ip1, t0)
		if !visible {
			delete(f.macs, ip1)
		}
		skipped := f.restore(Backup{MACs: []string{macB}, Addresses: []string{ip1.String()}, Name: "TV", NameOwner: true, Policy: "Kids"})
		if (len(skipped) == 0) != visible {
			t.Errorf("MACs visible %v: skipped %q", visible, skipped)
		}
	}
}

func TestRestore_createdIsNotSeen(t *testing.T) {
	f := restoreFixture(t)
	f.restore(
		Backup{MACs: []string{macA}, Name: "Tablet", NameOwner: true, Policy: "Kids"},
		Backup{Addresses: []string{ip2.String()}, Name: "TV", NameOwner: true, Policy: "Kids"},
	)
	const seen = `SELECT count(*) FROM device WHERE first_seen = ?1 AND last_seen = ?1`
	if n := query[int](f, seen, 0); n != 2 {
		t.Errorf("%d devices never seen, want 2", n)
	}
	// The second address turns out to be the tablet's: what was never seen must not make it older than it is.
	f.macs[ip2] = macA
	f.resolve(ip2, t0)
	if n := query[int](f, seen, t0.UnixMilli()); n != 1 || query[int](f, `SELECT count(*) FROM device`) != 1 {
		t.Errorf("%d devices seen first and last at that moment, want the one", n)
	}
	f.resolve(ip2, t0.Add(time.Hour))
	if first := query[int64](f, `SELECT first_seen FROM device`); first != t0.UnixMilli() {
		t.Errorf("first seen = %d", first)
	}
}

func TestRestore_newDeviceNeverGetsADeletedID(t *testing.T) {
	f := restoreFixture(t)
	id := f.resolve(ip1, t0)
	if err := f.Remove(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	f.restore(Backup{MACs: []string{macA}, Name: "TV", NameOwner: true, Policy: "Default"})
	if got := query[int64](f, `SELECT id FROM device`); got <= id {
		t.Errorf("id = %d, %d was deleted", got, id)
	}
}

func TestBackup_severalMACs(t *testing.T) {
	const macC = "02:00:00:00:00:0c"
	tablet := Backup{
		MACs: []string{macB, macA}, MAC: macB, Addresses: []string{ip1.String(), ip2.String()}, Name: "Tablet",
		NameOwner: true, Policy: "Kids",
	}
	from := restoreFixture(t)
	from.macs[ip1], from.macs[ip2] = macA, macB
	old, id := from.resolve(ip1, t0), from.resolve(ip2, t0.Add(time.Hour))
	from.merge(old, id, JoinedOwner)
	from.setPolicy(id, 2)
	if err := from.Rename(t.Context(), id, "Tablet"); err != nil {
		t.Fatal(err)
	}
	file := from.backup()
	if !reflect.DeepEqual(file, []Backup{tablet}) {
		t.Fatalf("devices = %+v, want %+v", file, tablet)
	}
	other := netip.MustParseAddr("192.0.2.50")

	t.Run("into an empty database", func(t *testing.T) {
		to := restoreFixture(t)
		if skipped := to.restore(file...); skipped != nil {
			t.Errorf("skipped %q", skipped)
		}
		if got := to.backup(); !reflect.DeepEqual(got, file) {
			t.Errorf("devices = %+v, want %+v", got, file)
		}
		if got := query[string](to, `SELECT d.mac || ' ' || group_concat(m.mac || ' ' || m.joined, ', ' ORDER BY m.mac)
			FROM device d JOIN device_mac m ON m.device_id = d.id`); got != macB+" "+macA+" seen, "+macB+" seen" {
			t.Errorf("MACs = %s", got)
		}
		for _, mac := range []string{macA, macB} {
			to.macs[other] = mac
			to.wantPolicy(other, 2)
			to.resolve(other, t0)
			to.wantDevices(1)
		}
		if first := query[int64](to, `SELECT min(first_seen) FROM device_mac`); first != t0.UnixMilli() {
			t.Errorf("first seen = %d", first)
		}
	})
	t.Run("found by any, bringing the others along", func(t *testing.T) {
		to := restoreFixture(t)
		to.macs[other] = macA
		here := to.resolve(other, t0)
		if skipped := to.restore(file...); skipped != nil {
			t.Errorf("skipped %q", skipped)
		}
		to.macs[other] = macB
		to.wantPolicy(other, 2)
		if got := to.resolve(other, t0); got != here {
			t.Errorf("device = %d, want %d", got, here)
		}
		to.wantDevices(1)
	})
	// Neither has a name or an address to be reported by.
	t.Run("two that are one here", func(t *testing.T) {
		to := restoreFixture(t)
		to.restore(file...)
		skipped := to.restore(Backup{MACs: []string{macA, macC}, Policy: "Kids"}, Backup{MACs: []string{macB}, Policy: "Extra"})
		to.macs[other] = macC
		if !slices.Equal(skipped, []string{macB}) || to.Policy(other) != 2 {
			t.Errorf("skipped %q, policy %d", skipped, to.Policy(other))
		}
	})
}

// A file from before a device could have several MACs.
func TestBackup_oldFileWithOneMAC(t *testing.T) {
	f := restoreFixture(t)
	var file []Backup
	if err := json.Unmarshal([]byte(`[
		{"mac":"02-00-00-00-00-0A","addresses":["192.0.2.1"],"name":"Tablet","nameOwner":true,"policy":"Kids"},
		{"mac":"","addresses":["192.0.2.9"],"name":"TV","nameOwner":true,"policy":"Extra"}]`), &file); err != nil {
		t.Fatal(err)
	}
	f.restore(file...)
	want := []Backup{
		{MACs: []string{}, Addresses: []string{"192.0.2.9"}, Name: "TV", NameOwner: true, Policy: "Extra"},
		{
			MACs: []string{macA}, MAC: macA, Addresses: []string{ip1.String()}, Name: "Tablet", NameOwner: true,
			Policy: "Kids",
		},
	}
	if got := f.backup(); !reflect.DeepEqual(got, want) {
		t.Errorf("devices = %+v, want %+v", got, want)
	}
	f.macs[ip2] = macA
	f.wantPolicy(ip2, 2)
}

// A version from before a device could have several MACs reads "mac" alone: without it the device would be lost there.
func TestBackup_olderVersionFindsAMAC(t *testing.T) {
	f := restoreFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macB
	old, id := f.resolve(ip1, t0), f.resolve(ip2, t0.Add(time.Hour))
	f.merge(old, id, JoinedOwner)
	f.setPolicy(id, 2)
	file, err := json.Marshal(f.backup())
	if err != nil {
		t.Fatal(err)
	}
	var older []struct {
		MAC string `json:"mac"`
	}
	if err := json.Unmarshal(file, &older); err != nil {
		t.Fatal(err)
	}
	if len(older) != 1 || older[0].MAC != macB {
		t.Errorf("an older version reads %+v, want the latest MAC %s", older, macB)
	}
}

func TestBackup_macsWinOverMAC(t *testing.T) {
	got, err := CheckBackup([]Backup{{MACs: []string{macB}, MAC: macA, Policy: "Kids"}}, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{macB, macA}; !slices.Equal(got[0].MACs, want) || got[0].MAC != "" {
		t.Errorf("device = %+v, want the MACs %q", got[0], want)
	}
}

func TestBackup_refusesMACs(t *testing.T) {
	for name, bs := range map[string][]Backup{
		"none":                {{MACs: []string{macA, "x"}, Policy: "Kids"}},
		"another device's":    {{MACs: []string{macA, macB}, Policy: "Kids"}, {MACs: []string{macB}, Policy: "Kids"}},
		"in the old spelling": {{MACs: []string{macA}, Policy: "Kids"}, {MAC: macA, Policy: "Kids"}},
	} {
		if _, err := CheckBackup(bs, func(string) bool { return true }); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBackup_boundsAddresses(t *testing.T) {
	f := restoreFixture(t)
	f.exec(`INSERT INTO device (id, mac, first_seen, last_seen, policy_id) VALUES (1, ?, 1, 1, 2)`, macA)
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 40)
		INSERT INTO device_addr (ip, device_id, last_seen) SELECT '2001:db8::' || i, 1, i FROM n`)
	got := f.backup()
	if len(got) != 1 || len(got[0].Addresses) != maxBackupAddrs || !slices.Contains(got[0].Addresses, "2001:db8::40") {
		t.Errorf("devices = %+v, want the last %d addresses", got, maxBackupAddrs)
	}
}

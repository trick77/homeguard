package device

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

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
	if skipped, err = f.RestoreTx(f.t.Context(), tx, bs, policies, t0); err != nil {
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
		{Addresses: []string{ip2.String()}, Name: "looked-up", Policy: "Extra"},
		{MAC: macA, Addresses: []string{ip1.String()}, Name: "Tablet", NameOwner: true, Policy: "Kids"},
		{MAC: macB, Addresses: []string{"192.0.2.9"}, Name: "TV", NameOwner: true, Policy: "Kids"},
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
	want := []Backup{{Addresses: []string{ip1.String()}, Name: "Mine", NameOwner: true, Policy: "Default"}}
	if got := f.backup(); f.Policy(ip1) != filter.DefaultPolicy || !reflect.DeepEqual(got, want) {
		t.Errorf("devices = %+v in %d, want %+v", got, f.Policy(ip1), want)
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

func TestRestore_newDeviceNeverGetsADeletedID(t *testing.T) {
	f := restoreFixture(t)
	id := f.resolve(ip1, t0)
	if err := f.Remove(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	f.restore(Backup{MAC: macA, Name: "TV", NameOwner: true, Policy: "Default"})
	if got := query[int64](f, `SELECT id FROM device`); got <= id {
		t.Errorf("id = %d, %d was deleted", got, id)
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

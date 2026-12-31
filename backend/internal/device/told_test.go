package device

import (
	"net/netip"
	"testing"
	"time"
)

var (
	ip3 = netip.MustParseAddr("fd00:1::3")
	ip4 = netip.MustParseAddr("fd00:1::4")
)

func (f *fixture) tell(at time.Time, macs map[netip.Addr]string) {
	f.t.Helper()
	if err := f.Told(f.t.Context(), macs, at); err != nil {
		f.t.Fatal(err)
	}
}

// A TV asks from several addresses at once, and the router knows the MAC behind only one.
func TestTold_merges(t *testing.T) {
	f := newMatchFixture(t)
	f.macs[ip1] = vendorMAC // a name would need a random one
	tv := f.resolve(ip1, t0)
	f.exec(`UPDATE device SET name = 'TV', name_owner = 1 WHERE id = ?`, tv)
	ghost := f.resolve(ip3, t0.Add(-48*time.Hour)) // seen first, and long ago
	f.exec(`INSERT INTO incident (id, device_id, indicator, class, state, count, first_seen, last_seen)
		VALUES (1, ?, 'bad.example', 'threat', 'open', 1, 1, 1)`, ghost)
	f.exec(`INSERT INTO signal (device_id, kind, state, first_seen, last_seen) VALUES (?, 'beacon', 'open', 1, 1)`, ghost)
	f.resolve(ip1, t0.Add(time.Second)) // still asking

	f.tell(t0, map[netip.Addr]string{ip3: vendorMAC, ip4: vendorMAC})
	f.wantDevices(1)
	f.wantMapped(ip3, tv)
	for _, table := range []string{"incident", "signal"} {
		if id := query[int64](f.fixture, `SELECT device_id FROM `+table); id != tv {
			t.Errorf("the %s is device %d's, want %d", table, id, tv)
		}
	}
	if len(f.merged) != 1 || f.merged[0] != [2]int64{ghost, tv} {
		t.Errorf("told of %v", f.merged)
	}
	f.wantMACs(tv, vendorMAC+": "+vendorMAC+" seen")
	if id := f.resolve(ip3, t0); id != tv {
		t.Errorf("the cache still says device %d", id)
	}
	// Told before it ever asked: never a device of its own.
	if id := f.resolve(ip4, t0); id != tv {
		t.Errorf("a told address is device %d, want %d", id, tv)
	}
	f.wantDevices(1)
}

func TestTold_onlySuggests(t *testing.T) {
	const tv, ghost = "tv", "ghost"
	for _, tc := range []struct{ name, on, change string }{
		{"known in a policy", tv, `UPDATE device SET policy_id = 2 WHERE id = ?`},
		{"known muted", tv, `UPDATE device SET muted_until = 9e15 WHERE id = ?`},
		{"known frozen", tv, `UPDATE device SET frozen_at = 1 WHERE id = ?`},
		{"known banned", tv, `UPDATE device SET banned_at = 1 WHERE id = ?`},
		{"known has a normal", tv, `INSERT INTO normal (device_id, kind, source, created_at, last_seen)
			VALUES (?, 'beacon', 'owner', 1, 1)`},
		{"other in a policy", ghost, `UPDATE device SET policy_id = 2 WHERE id = ?`},
		{"other muted", ghost, `UPDATE device SET muted_until = 9e15 WHERE id = ?`},
		{"other frozen", ghost, `UPDATE device SET frozen_at = 1 WHERE id = ?`},
		{"other banned", ghost, `UPDATE device SET banned_at = 1 WHERE id = ?`},
		{"other named", ghost, `UPDATE device SET name = 'x', name_owner = 1 WHERE id = ?`},
		{"other has an address nobody told", ghost,
			`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('fd00:1::9', ?, 1)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMatchFixture(t)
			f.exec(`INSERT OR IGNORE INTO policy (id, name) VALUES (2, 'other')`)
			f.macs[ip1] = macA
			ids := map[string]int64{tv: f.resolve(ip1, t0), ghost: f.resolve(ip3, t0)}
			f.exec(tc.change, ids[tc.on])
			f.tell(t0, map[netip.Addr]string{ip3: macA, ip4: macA})
			f.wantDevices(2)
			f.wantSameAs(ids[ghost], ids[tv])
			if id := f.resolve(ip4, t0); (id == ids[tv]) != (tc.on == ghost) {
				t.Errorf("the next address is device %d, the known one is %d", id, ids[tv])
			}
		})
	}
}

func TestTold_leavesAlone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setUp func(f *matchFixture, known, other int64)
	}{
		{"known said to be different", func(f *matchFixture, known, _ int64) {
			f.exec(`UPDATE device SET same_as_off = 1 WHERE id = ?`, known)
		}},
		{"other said to be different", func(f *matchFixture, _, other int64) {
			f.exec(`UPDATE device SET same_as_off = 1 WHERE id = ?`, other)
		}},
		{"other has a MAC", func(f *matchFixture, _, other int64) {
			f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES (?, ?, 1, 1, 'seen')`, macB, other)
		}},
		{"the neighbour table has the address", func(f *matchFixture, _, _ int64) { f.macs[ip3] = macB }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMatchFixture(t)
			f.macs[ip1] = macA
			known, other := f.resolve(ip1, t0), f.resolve(ip3, t0)
			tc.setUp(f, known, other)
			f.tell(t0, map[netip.Addr]string{ip3: macA})
			f.wantDevices(2)
			f.wantSameAs(other, 0)
		})
	}
	t.Run("nobody has the MAC", func(t *testing.T) {
		f := newMatchFixture(t)
		other := f.resolve(ip3, t0)
		f.tell(t0, map[netip.Addr]string{ip3: macA})
		f.wantDevices(1)
		f.wantSameAs(other, 0)
	})
}

// A ban and a freeze go by what the neighbour table says, never by what a device tells.
func TestTold_neverBans(t *testing.T) {
	f := newMatchFixture(t)
	f.macs[ip1] = macA
	id := f.resolve(ip1, t0)
	f.tell(t0, map[netip.Addr]string{ip3: macA})
	if f.resolve(ip3, t0) != id {
		t.Fatal("not one device")
	}
	f.must(f.Ban(t.Context(), id))
	f.wantBanned(true, ip1)
	f.wantBanned(false, ip3)
	// So it has to be shown.
	ips := []string{ip1.String(), ip3.String(), ip4.String()}
	if got := f.OnlyTold(ips, t0); len(got) != 1 || got[0] != ip3.String() {
		t.Errorf("only told: %v, want %s", got, ip3)
	}
	f.macs[ip3] = macA
	if got := f.OnlyTold(ips, t0); len(got) != 0 {
		t.Errorf("only told: %v, though the neighbour table has it", got)
	}
}

// Two devices claim it by now: it is nobody's, at once.
func TestTold_disputed(t *testing.T) {
	f := newMatchFixture(t)
	f.macs[ip1] = macA
	known := f.resolve(ip1, t0)
	f.tell(t0, map[netip.Addr]string{ip3: macA})
	f.tell(t0.Add(time.Minute), map[netip.Addr]string{ip3: ""})
	if id := f.resolve(ip3, t0.Add(2*time.Minute)); id == known {
		t.Error("still taken for the first one's")
	}
}

func TestTold_expires(t *testing.T) {
	f := newMatchFixture(t)
	f.macs[ip1] = macA
	known := f.resolve(ip1, t0)
	f.tell(t0, map[netip.Addr]string{ip3: macA, ip4: macA})
	if id := f.resolve(ip3, t0.Add(toldFor)); id != known {
		t.Errorf("told an hour ago: device %d, want %d", id, known)
	}
	if id := f.resolve(ip4, t0.Add(toldFor+time.Second)); id == known {
		t.Error("told too long ago, and still believed")
	}
	f.tell(t0.Add(2*toldFor), nil)
	if len(f.told) != 0 {
		t.Errorf("%d addresses kept", len(f.told))
	}
}

func TestResolve_tellsOfTheUnknown(t *testing.T) {
	f := newMatchFixture(t)
	n := 0
	f.opt.Unknown = func() { n++ }
	f.macs[ip1] = macA
	f.resolve(ip1, t0)
	if n != 0 {
		t.Error("told of a device with a MAC")
	}
	for _, step := range []struct {
		at   time.Duration
		want int
	}{{0, 1}, {2 * time.Minute, 1}, {4 * time.Minute, 1}, {time.Hour, 2}, {time.Hour + 2*time.Minute, 2}} {
		f.resolve(ip3, t0.Add(step.at))
		if n != step.want {
			t.Errorf("after %s told %d times of the one without, want %d", step.at, n, step.want)
		}
	}
	f.resolve(ip1, t0.Add(time.Hour))
	if n != 2 {
		t.Error("told of a device with a MAC after a pause")
	}
}

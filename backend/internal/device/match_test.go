package device

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	vendorMAC  = "00:03:93:00:00:01"
	vendorMAC2 = "00:03:93:00:00:02"
)

// matchFixture has names by address, as the router and the devices themselves tell them.
type matchFixture struct {
	*fixture
	ptr, announced map[netip.Addr]string
	merged         [][2]int64
}

func newMatchFixture(t *testing.T) *matchFixture {
	t.Helper()
	f := &matchFixture{fixture: newPolicyFixture(t), ptr: map[netip.Addr]string{}, announced: map[netip.Addr]string{}}
	source := func(names map[netip.Addr]string) func(context.Context, netip.Addr) (string, bool, error) {
		return func(_ context.Context, ip netip.Addr) (string, bool, error) {
			return names[ip], names[ip] != "", nil
		}
	}
	f.opt.PTR, f.opt.Announced = source(f.ptr), source(f.announced)
	f.opt.Merged = func(from, to int64) { f.merged = append(f.merged, [2]int64{from, to}) }
	return f
}

// knownDevice is a device named in a round of its own.
func (f *matchFixture) knownDevice(ip netip.Addr, mac, name string, at time.Time) int64 {
	f.t.Helper()
	f.macs[ip], f.ptr[ip] = mac, name
	id := f.resolve(ip, at)
	f.nameRound(at)
	return id
}

func (f *matchFixture) wantSameAs(id, want int64) {
	f.t.Helper()
	if got := query[int64](f.fixture, `SELECT coalesce(same_as, 0) FROM device WHERE id = ?`, id); got != want {
		f.t.Errorf("device %d: same_as = %d, want %d", id, got, want)
	}
}

func TestMatch_mergesTheChangedMAC(t *testing.T) {
	for _, tc := range []struct{ name, ptr, announced string }{
		{"both by the router", "maxs-iphone.lan", ""},
		{"once by the router, once by itself", "", "Maxs iPhone.local"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMatchFixture(t)
			known := f.knownDevice(ip1, macA, "maxs-iphone.lan", t0)
			f.exec(`UPDATE device SET queries = 7, blocked = 2 WHERE id = ?`, known)
			f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries)
				VALUES (?, 'old.example', 1, 2, 3)`, known)

			later := t0.Add(48 * time.Hour)
			f.macs[ip2], f.ptr[ip2], f.announced[ip2] = macB, tc.ptr, tc.announced
			newer := f.resolve(ip2, later)
			if newer == known {
				t.Fatal("one device before the round")
			}
			f.exec(`UPDATE device SET queries = 1 WHERE id = ?`, newer)
			f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries)
				VALUES (?, 'new.example', 4, 5, 6)`, newer)
			f.nameRound(later)

			f.wantDevices(1)
			if got := query[string](f.fixture, `SELECT concat_ws(' ', id = ?, name, policy_id IS NULL, queries, blocked)
				FROM device`, known); got != "1 maxs-iphone.lan 1 8 2" {
				t.Errorf("device = %q", got)
			}
			if n := query[int](f.fixture, `SELECT count(*) FROM device_domain WHERE device_id = ?`, known); n != 2 {
				t.Errorf("%d domains, want 2", n)
			}
			f.wantMACs(known, macB+": "+macA+" seen, "+macB+" name")
			if len(f.merged) != 1 || f.merged[0] != [2]int64{newer, known} {
				t.Errorf("told of %v", f.merged)
			}
			// Within the minute in which the cache alone answers.
			if id := f.resolve(ip2, later); id != known {
				t.Errorf("the new address is device %d, want %d", id, known)
			}
			f.setPolicy(known, kids)
			f.wantPolicy(ip2, kids)
		})
	}
}

// The key may reach the known device last: the one seen first keeps its id all the same, and the other, due in the same
// round, is not asked any more.
func TestMatch_mergesIntoTheOlder(t *testing.T) {
	f := newMatchFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macB
	known, newer := f.resolve(ip1, t0), f.resolve(ip2, t0.Add(time.Hour))
	f.exec(`INSERT INTO device_claim (device_id, claim, seen_at) VALUES (?, 'maxsphone', 1)`, newer)
	f.ptr[ip1], f.ptr[ip2] = "maxs-phone.lan", "maxs-phone.lan"
	ptr := f.opt.PTR
	asked := 0
	f.opt.PTR = func(ctx context.Context, ip netip.Addr) (string, bool, error) { asked++; return ptr(ctx, ip) }
	f.nameRound(t0.Add(time.Hour))
	f.wantDevices(1)
	f.wantMACs(known, macB+": "+macA+" seen, "+macB+" name")
	if asked != 1 {
		t.Errorf("%d lookups, want 1", asked)
	}
}

func TestMatch_suggests(t *testing.T) {
	const name = "maxs-phone.lan"
	first := t0.Add(48 * time.Hour) // the new device's first sight
	for _, tc := range []struct {
		name             string
		knownMAC, newMAC string // "" for macA and macB
		reported         string // "" for name
		change           func(f *matchFixture, known, newer int64)
		round            time.Duration // after the first sight
		merges           bool
	}{
		{name: "nothing missing", merges: true},
		{name: "just new", round: newFor - time.Millisecond, merges: true},
		{name: "not new", round: newFor},
		{name: "known one in another policy", change: func(f *matchFixture, known, _ int64) { f.setPolicy(known, kids) }},
		{name: "known one muted", change: func(f *matchFixture, known, _ int64) {
			f.exec(`UPDATE device SET muted_until = ? WHERE id = ?`, first.Add(time.Second).UnixMilli(), known)
		}},
		{name: "known one muted until now", merges: true, change: func(f *matchFixture, known, _ int64) {
			f.exec(`UPDATE device SET muted_until = ? WHERE id = ?`, first.UnixMilli(), known)
		}},
		{name: "known one has an owner's normal", change: func(f *matchFixture, known, _ int64) {
			f.exec(`INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
				VALUES (?, 'beacon', 'a.example', 'owner', 1, 1)`, known)
		}},
		{name: "known one has learned", merges: true, change: func(f *matchFixture, known, _ int64) {
			f.exec(`INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
				VALUES (?, 'beacon', 'a.example', 'learned', 1, 1)`, known)
		}},
		{name: "vendor MAC on the new one", newMAC: vendorMAC},
		{name: "vendor MAC on the known one", knownMAC: vendorMAC},
		{name: "one vendor MAC among the known one's", change: func(f *matchFixture, known, _ int64) {
			f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES (?, ?, 1, 1, 'owner')`,
				vendorMAC2, known)
		}},
		{name: "factory name", reported: "iPhone-2.lan"},
		{name: "known one still asks", change: func(f *matchFixture, known, _ int64) {
			if id := f.resolve(ip1, first); id != known {
				t.Fatalf("device = %d, want %d", id, known)
			}
		}},
		{name: "new one in another policy", change: func(f *matchFixture, _, newer int64) { f.setPolicy(newer, kids) }},
		{name: "new one named by the owner", change: func(f *matchFixture, _, newer int64) {
			if err := f.Rename(t.Context(), newer, "Guest"); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMatchFixture(t)
			or := func(s, other string) string {
				if s == "" {
					return other
				}
				return s
			}
			reported := or(tc.reported, name)
			known := f.knownDevice(ip1, or(tc.knownMAC, macA), reported, t0)
			f.macs[ip2], f.ptr[ip2] = or(tc.newMAC, macB), reported
			newer := f.resolve(ip2, first)
			if tc.change != nil {
				tc.change(f, known, newer)
			}
			f.nameRound(first.Add(tc.round))
			if tc.merges {
				f.wantDevices(1)
				return
			}
			f.wantDevices(2)
			f.wantSameAs(newer, known)
			f.wantSameAs(known, 0)
			if len(f.merged) != 0 {
				t.Errorf("told of %v", f.merged)
			}
		})
	}
}

func TestMatch_ambiguous(t *testing.T) {
	const name = "maxs-phone.lan"
	later := t0.Add(48 * time.Hour)
	for _, tc := range []struct {
		name  string
		setup func(f *matchFixture, newer int64)
	}{
		{"two others", func(f *matchFixture, _ int64) {
			f.exec(`INSERT INTO device (id, first_seen, last_seen) VALUES (90, 1, 1)`)
			f.exec(`INSERT INTO device_claim (device_id, claim, seen_at) VALUES (90, 'maxsphone', 1)`)
		}},
		{"three others", func(f *matchFixture, _ int64) {
			f.exec(`INSERT INTO device (id, first_seen, last_seen) VALUES (90, 1, 1), (91, 1, 1)`)
			f.exec(`INSERT INTO device_claim (device_id, claim, seen_at) VALUES (90, 'maxsphone', 1), (91, 'maxsphone', 1)`)
		}},
		{"declined by the owner", func(f *matchFixture, newer int64) {
			f.exec(`UPDATE device SET same_as_off = 1 WHERE id = ?`, newer)
		}},
		{"nobody else", func(f *matchFixture, _ int64) {
			f.exec(`DELETE FROM device_claim`)
			delete(f.ptr, ip1) // the known one is due again too
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMatchFixture(t)
			f.knownDevice(ip1, macA, name, t0)
			f.macs[ip2], f.ptr[ip2] = macB, name
			newer := f.resolve(ip2, later)
			tc.setup(f, newer)
			before := query[int](f.fixture, `SELECT count(*) FROM device`)
			f.nameRound(later)
			if got := f.claims(newer); got != "maxsphone" { // the round did reach it
				t.Fatalf("keys = %q", got)
			}
			f.wantDevices(before)
			if n := query[int](f.fixture, `SELECT count(*) FROM device WHERE same_as IS NOT NULL`); n != 0 {
				t.Errorf("%d suggestions, want none", n)
			}
		})
	}
}

// A key is matched when it is new, not in every round: what the owner separated or what was once ambiguous stays.
func TestMatch_onlyNewKeys(t *testing.T) {
	f := newMatchFixture(t)
	f.knownDevice(ip1, vendorMAC, "maxs-phone.lan", t0)
	f.macs[ip2], f.ptr[ip2] = macB, "maxs-phone.lan"
	later := t0.Add(time.Hour)
	newer := f.resolve(ip2, later)
	f.nameRound(later)
	f.exec(`UPDATE device SET same_as = NULL, name_checked_at = NULL`)
	f.nameRound(later)
	if query[bool](f.fixture, `SELECT name_checked_at IS NULL FROM device WHERE id = ?`, newer) {
		t.Fatal("the second round did not reach the device")
	}
	f.wantSameAs(newer, 0)
}

// The owner's "different device" outlasts a new name that both report.
func TestNotSame(t *testing.T) {
	f := newMatchFixture(t)
	known := f.knownDevice(ip1, vendorMAC, "maxs-phone.lan", t0)
	later := t0.Add(time.Hour)
	newer := f.knownDevice(ip2, macB, "maxs-phone.lan", later)
	f.wantSameAs(newer, known)

	if err := f.NotSame(t.Context(), newer); err != nil {
		t.Fatal(err)
	}
	f.wantSameAs(newer, 0)

	f.ptr[ip1], f.ptr[ip2] = "annas-phone.lan", "annas-phone.lan"
	f.exec(`UPDATE device SET name_checked_at = NULL`)
	f.nameRound(later)
	for _, id := range []int64{known, newer} {
		if got := f.claims(id); got != "annasphone maxsphone" { // the round did reach it
			t.Fatalf("keys of device %d = %q", id, got)
		}
	}
	f.wantDevices(2)
	f.wantSameAs(newer, 0)
	f.wantSameAs(known, 0)

	if err := f.NotSame(t.Context(), 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
}

// Merged by the owner while its lookup is on the way: the names belong to nobody any more.
func TestMatch_mergedDuringTheLookup(t *testing.T) {
	f := newMatchFixture(t)
	known := f.knownDevice(ip1, macA, "tv.lan", t0)
	f.macs[ip2] = macB
	newer := f.resolve(ip2, t0)
	f.opt.PTR = func(context.Context, netip.Addr) (string, bool, error) {
		f.merge(newer, known, JoinedOwner)
		return "other.lan", true, nil
	}
	f.nameRound(t0)
	f.wantDevices(1)
	if got := f.claims(known); got != "tv" {
		t.Errorf("keys = %q", got)
	}
	if got := query[string](f.fixture, `SELECT name FROM device`); got != "tv.lan" {
		t.Errorf("name = %q", got)
	}
}

func TestClaimKey(t *testing.T) {
	for name, want := range map[string]string{
		"Maxs iPhone.local":       "maxsiphone",
		"Maxs iPhone":             "maxsiphone",
		"maxs-iphone.lan":         "maxsiphone",
		`Maxs\032iPhone.local.`:   "maxsiphone",
		`Dr\.\032Max.local`:       "drmax",
		`J\195\188rgs\032TV.lan`:  "jürgstv",
		"ÜBER-TV_2":               "übertv2",
		`tv\`:                     "tv",
		`tv\0`:                    "tv0",
		`tv\999x`:                 "tv999x",
		"tv\xff":                  "tv",
		"***.lan":                 "",
		".lan":                    "",
		"":                        "",
		strings.Repeat("a", 3000): strings.Repeat("a", 3000),
	} {
		if got := claimKey(name); got != want {
			t.Errorf("claimKey(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestAnnouncedKey(t *testing.T) {
	for name, want := range map[string]string{
		"Maxs iPhone":       "maxsiphone",
		"Maxs iPhone.local": "maxsiphone",
		"Dr. Max":           "drmax",
		"Dr. Max.Local":     "drmax",
		`Max\032 TV`:        "max032tv", // no escape: the name is as the device wrote it
		".local":            "",
		"":                  "",
	} {
		if got := announcedKey(name); got != want {
			t.Errorf("announcedKey(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestFactoryName(t *testing.T) {
	for key, want := range map[string]bool{
		"iphone": true, "iphone2": true, "desktopab12cd": true, "galaxys24": true, "macbookpro": true,
		"maxsiphone": false, "tv": false, "mac": false, "": false,
	} {
		if got := factoryName(key); got != want {
			t.Errorf("factoryName(%q) = %v, want %v", key, got, want)
		}
	}
}

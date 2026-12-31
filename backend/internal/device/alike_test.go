package device

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// lookUp has a device look up names, one a minute, a second later than at.
func (f *fixture) lookUp(id int64, at time.Time, names ...string) {
	f.t.Helper()
	for i, name := range names {
		f.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms)
			VALUES (?, ?, '', ?, 1, 'allowed', 0, 0, 0)`, at.Add(time.Duration(i)*time.Minute).UnixMilli(), id, name)
	}
}

func numbered(n int, domain string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("n%d.%s", i, domain)
	}
	return out
}

// alikeFixture is a home with a PC and seven more known devices that ask for something, and an address without a MAC.
func alikeFixture(t *testing.T) (f *matchFixture, pc, other, ghost int64) {
	f = newMatchFixture(t)
	var known []int64
	for i := range 8 {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)})
		f.macs[ip] = fmt.Sprintf("00:03:93:00:01:%02x", i)
		id := f.resolve(ip, t0)
		f.lookUp(id, t0.Add(-5*time.Hour), "everybody.example")
		known = append(known, id)
	}
	return f, known[0], known[1], f.resolve(ip3, t0)
}

func (f *fixture) alikeAt(last, now time.Time) {
	f.t.Helper()
	if err := f.alike(f.t.Context(), last, now); err != nil {
		f.t.Fatal(err)
	}
}

func TestAlike(t *testing.T) {
	var (
		start = t0.Add(-3 * time.Hour)
		rare  = numbered(15, "games.example")
	)
	for _, tc := range []struct {
		name  string
		setup func(f *matchFixture, pc, other, ghost int64)
		found bool
	}{
		{"the same rare names at the same moment", func(f *matchFixture, pc, _, ghost int64) {
			f.lookUp(pc, start, rare...)
			f.lookUp(ghost, start.Add(time.Second), rare...)
		}, true},
		{"the one without a MAC first", func(f *matchFixture, pc, _, ghost int64) {
			f.lookUp(ghost, start, rare...)
			f.lookUp(pc, start.Add(togetherFor), rare...)
		}, true},
		{"the same names at another time", func(f *matchFixture, pc, _, ghost int64) {
			f.lookUp(pc, start, rare...)
			f.lookUp(ghost, start.Add(togetherFor+time.Millisecond), rare...)
		}, false},
		{"another of the same model, which coincides now and then", func(f *matchFixture, pc, _, ghost int64) {
			for i := range 5 {
				at := start.Add(time.Duration(i) * 20 * time.Minute)
				f.lookUp(pc, at, rare...)
				if i > 1 {
					at = at.Add(30 * time.Second)
				}
				f.lookUp(ghost, at, rare...)
			}
		}, false},
		{"mostly at the same moment, A and AAAA each", func(f *matchFixture, pc, _, ghost int64) {
			for i := range 5 {
				at := start.Add(time.Duration(i) * 20 * time.Minute)
				f.lookUp(ghost, at, rare...)
				f.lookUp(ghost, at.Add(time.Millisecond), rare...)
				if i > 1 {
					f.lookUp(pc, at.Add(time.Second), rare...)
					f.lookUp(pc, at.Add(time.Second+time.Millisecond), rare...)
				}
			}
		}, true},
		{"another device just as often", func(f *matchFixture, pc, other, ghost int64) {
			for _, id := range []int64{pc, other, ghost} {
				f.lookUp(id, start, rare...)
			}
		}, false},
		{"another device more than half as often", func(f *matchFixture, pc, other, ghost int64) {
			f.lookUp(pc, start, rare...)
			f.lookUp(ghost, start, append(rare, numbered(9, "b.example")...)...)
			f.lookUp(other, start.Add(15*time.Minute), numbered(9, "b.example")...)
		}, false},
		{"too few names, however often", func(f *matchFixture, pc, _, ghost int64) {
			for i := range 10 {
				at := start.Add(time.Duration(i) * 10 * time.Minute)
				f.lookUp(pc, at, rare[:alikeNames-1]...)
				f.lookUp(ghost, at, rare[:alikeNames-1]...)
			}
		}, false},
		{"names everybody looks up", func(f *matchFixture, pc, _, ghost int64) {
			common := numbered(40, "common.example")
			for id := range f.known() {
				f.lookUp(id, start.Add(-time.Hour-time.Duration(id)*time.Minute/7), common...)
			}
			f.lookUp(pc, start, common...)
			f.lookUp(ghost, start, common...)
		}, false},
		{"names of the home", func(f *matchFixture, pc, _, ghost int64) {
			for _, names := range [][]string{numbered(15, "lan"), numbered(15, "in-addr.arpa"), numbered(15, "fritz.box")} {
				f.lookUp(pc, start, names...)
				f.lookUp(ghost, start, names...)
			}
		}, false},
		{"too long ago", func(f *matchFixture, pc, _, ghost int64) {
			f.lookUp(pc, start.Add(-alikeSpan), rare...)
			f.lookUp(ghost, start.Add(-alikeSpan), rare...)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, pc, other, ghost := alikeFixture(t)
			tc.setup(f, pc, other, ghost)
			f.alikeAt(time.Time{}, t0)
			want := int64(0)
			if tc.found {
				want = pc
				if why := query[string](f.fixture, `SELECT same_as_why FROM device WHERE id = ?`, ghost); why != whyLookups {
					t.Errorf("why = %q", why)
				}
			}
			f.wantSameAs(ghost, want)
			f.wantDevices(9) // never merged
		})
	}
}

// known are the devices with a MAC.
func (f *matchFixture) known() map[int64]bool {
	f.t.Helper()
	ids, err := f.idSet(f.t.Context(), `SELECT DISTINCT device_id FROM device_mac`)
	if err != nil {
		f.t.Fatal(err)
	}
	return ids
}

func TestAlike_leavesDecisionsAlone(t *testing.T) {
	const ofGhost, ofPC = "ghost", "pc"
	for _, tc := range []struct{ name, on, change string }{
		{"said different", ofGhost, `UPDATE device SET same_as_off = 1 WHERE id = ?`},
		{"said different of the known one", ofPC, `UPDATE device SET same_as_off = 1 WHERE id = ?`},
		{"named by the owner", ofGhost, `UPDATE device SET name = 'x', name_owner = 1 WHERE id = ?`},
		{"suggested already", ofGhost, `UPDATE device SET same_as = 2, same_as_why = 'name' WHERE id = ?`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, pc, _, ghost := alikeFixture(t)
			names := numbered(15, "games.example")
			f.lookUp(pc, t0.Add(-time.Hour), names...)
			f.lookUp(ghost, t0.Add(-time.Hour), names...)
			f.exec(tc.change, map[string]int64{ofGhost: ghost, ofPC: pc}[tc.on])
			before := query[int64](f.fixture, `SELECT coalesce(same_as, 0) FROM device WHERE id = ?`, ghost)
			f.alikeAt(time.Time{}, t0)
			f.wantSameAs(ghost, before)
		})
	}
}

// Without a word from it since the last look there is nothing new to find: the log is not read.
func TestAlike_onlyWhoAskedSince(t *testing.T) {
	f, pc, _, ghost := alikeFixture(t)
	names := numbered(15, "games.example")
	f.lookUp(pc, t0.Add(-time.Hour), names...)
	f.lookUp(ghost, t0.Add(-time.Hour), names...)
	f.alikeAt(t0.Add(2*stampEvery), t0.Add(alikeEvery))
	f.wantSameAs(ghost, 0)
	f.alikeAt(t0, t0.Add(alikeEvery)) // last_seen lags
	f.wantSameAs(ghost, pc)

	if err := f.NotSame(t.Context(), ghost); err != nil {
		t.Fatal(err)
	}
	f.alikeAt(time.Time{}, t0.Add(alikeEvery))
	f.wantSameAs(ghost, 0)
}

// The owner is asked about a pair once, not in each direction, and answers it once.
func TestSuggestions_oneQuestionPerPair(t *testing.T) {
	f, pc, _, ghost := alikeFixture(t)
	names := numbered(15, "games.example")
	f.lookUp(pc, t0.Add(-time.Hour), names...)
	f.lookUp(ghost, t0.Add(-time.Hour), names...)
	const suggest = `UPDATE device SET same_as = ?, same_as_why = 'name' WHERE id = ?`
	f.exec(suggest, ghost, pc)
	f.alikeAt(time.Time{}, t0)
	f.wantSameAs(ghost, 0)
	f.wantSameAs(pc, ghost)

	// Told by the device: that replaces it. The known one is frozen, so the two are not merged.
	f.exec(`UPDATE device SET frozen_at = 1 WHERE id = ?`, pc)
	f.tell(t0, map[netip.Addr]string{ip3: query[string](f.fixture, `SELECT mac FROM device WHERE id = ?`, pc)})
	f.wantSameAs(ghost, pc)
	f.wantSameAs(pc, 0)

	f.exec(suggest, ghost, pc)
	if err := f.NotSame(t.Context(), ghost); err != nil {
		t.Fatal(err)
	}
	f.wantSameAs(ghost, 0)
	f.wantSameAs(pc, 0)
}

// A name both report is the better evidence: it may still merge the two.
func TestAlike_doesNotStandInTheWayOfAName(t *testing.T) {
	f := newMatchFixture(t)
	old := f.knownDevice(ip1, macA, "maxs-phone.lan", t0)
	at := t0.Add(time.Hour)
	f.ptr[ip2] = "maxs-phone.lan"
	f.macs[ip2] = macB
	id := f.resolve(ip2, at)
	f.nameRound(at)
	f.exec(`UPDATE device SET same_as = ?, same_as_why = 'lookups' WHERE id = ?`, old, id)
	f.nameRound(at.Add(quietFor))
	f.wantDevices(1)
}

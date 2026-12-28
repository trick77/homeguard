package device

import (
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"testing"

	"github.com/trick77/homeguard/internal/filter"
)

const (
	kids   int64 = 2
	guests int64 = 3
)

func newPolicyFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.exec(`INSERT INTO policy (id, name) VALUES (?, 'kids'), (?, 'guests')`, kids, guests)
	return f
}

func (f *fixture) setPolicy(device, policy int64) {
	f.t.Helper()
	if err := f.SetPolicy(f.t.Context(), device, policy); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) wantPolicy(ip netip.Addr, want int64) {
	f.t.Helper()
	if got := f.Policy(ip); got != want {
		f.t.Errorf("policy of %s = %d, want %d", ip, got, want)
	}
}

// wantHeld wants so many MACs and addresses in memory.
func (f *fixture) wantHeld(macs, ips int) {
	f.t.Helper()
	if len(f.policies.byMAC) != macs || len(f.policies.byIP) != ips {
		f.t.Errorf("held: %v, %v, want %d MACs and %d addresses", f.policies.byMAC, f.policies.byIP, macs, ips)
	}
}

// reloaded is f as after a restart.
func (f *fixture) reloaded() *fixture {
	f.t.Helper()
	again := *f
	again.Devices = New(f.opt)
	if err := again.Load(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
	return &again
}

func TestPolicy_byAddress(t *testing.T) {
	f := newPolicyFixture(t)
	f.wantPolicy(ip1, filter.DefaultPolicy)
	id := f.resolve(ip1, t0)
	f.resolve(ip2, t0)
	f.setPolicy(id, kids)
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantPolicy(ip1, kids)
		f.wantPolicy(netip.MustParseAddr("::ffff:192.0.2.1"), kids)
		f.wantPolicy(ip2, filter.DefaultPolicy)
		f.wantPolicy(netip.Addr{}, filter.DefaultPolicy)
	}
	f.setPolicy(id, guests)
	f.wantPolicy(ip1, guests)

	for _, back := range []int64{filter.DefaultPolicy, 0} {
		f.setPolicy(id, kids)
		f.setPolicy(id, back)
		f.wantPolicy(ip1, filter.DefaultPolicy)
		f.wantHeld(0, 0)
		if n := query[int](f, `SELECT count(*) FROM device WHERE policy_id IS NOT NULL`); n != 0 {
			t.Errorf("%d: the default policy is stored as an id", back)
		}
	}
}

func TestPolicy_byMAC(t *testing.T) {
	f := newPolicyFixture(t)
	f.macs[ip1] = macA
	id := f.resolve(ip1, t0)
	f.setPolicy(id, kids)
	// Under a new address before anything was resolved there.
	f.macs[ip2] = macA
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantPolicy(ip1, kids)
		f.wantPolicy(ip2, kids)
	}
	f.resolve(ip2, t0)
	// The neighbour table forgets, the addresses are still the device's.
	delete(f.macs, ip1)
	delete(f.macs, ip2)
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantPolicy(ip1, kids)
		f.wantPolicy(ip2, kids)
	}
}

func TestPolicy_byAnyMAC(t *testing.T) {
	f := newPolicyFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macB
	from, to := f.resolve(ip1, t0), f.resolve(ip2, t0)
	f.setPolicy(from, guests)
	f.setPolicy(to, kids)
	f.merge(from, to, JoinedName)
	other := netip.MustParseAddr("192.0.2.50") // nothing was resolved there
	want := func(policy int64, macs, ips int) {
		t.Helper()
		for _, f := range []*fixture{f, f.reloaded()} {
			for _, mac := range []string{macA, macB} {
				f.macs[other] = mac
				f.wantPolicy(other, policy)
			}
			f.wantPolicy(ip1, policy)
			f.wantPolicy(ip2, policy)
			f.wantHeld(macs, ips)
		}
	}
	want(kids, 2, 2)
	f.setPolicy(to, guests)
	want(guests, 2, 2)
	f.setPolicy(to, filter.DefaultPolicy)
	want(filter.DefaultPolicy, 0, 0)
}

// The target is in the default policy: nothing of the other's is left for its MAC and address.
func TestPolicy_mergeIntoTheDefault(t *testing.T) {
	f := newPolicyFixture(t)
	f.macs[ip1], f.macs[ip2] = macA, macB
	from, to := f.resolve(ip1, t0), f.resolve(ip2, t0)
	f.setPolicy(from, kids)
	f.merge(from, to, JoinedOwner)
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantPolicy(ip1, filter.DefaultPolicy)
		f.wantHeld(0, 0)
	}
}

// After a DHCP change the address says who had it before, the MAC who has it now.
func TestPolicy_unknownMACIsNotItsPredecessor(t *testing.T) {
	f := newPolicyFixture(t)
	f.macs[ip1] = macA
	f.setPolicy(f.resolve(ip1, t0), kids)
	f.macs[ip1] = macB
	f.wantPolicy(ip1, filter.DefaultPolicy)
	f.resolve(ip1, t0)
	f.wantPolicy(ip1, filter.DefaultPolicy)
	delete(f.macs, ip1)
	f.wantPolicy(ip1, filter.DefaultPolicy) // the address went to the new device
	f.macs[ip2] = macA
	f.wantPolicy(ip2, kids)
}

// A device assigned while only its address was known keeps its policy when its MAC appears.
func TestPolicy_MACLearnedLater(t *testing.T) {
	f := newPolicyFixture(t)
	f.setPolicy(f.resolve(ip1, t0), kids)
	f.macs[ip1] = macA
	f.resolve(ip1, t0)
	f.wantPolicy(ip1, kids)
	f.wantHeld(1, 1)
}

func TestPolicy_mergeKeepsTheTargets(t *testing.T) {
	for _, tc := range []struct {
		name          string
		known, ghost  int64
		macs, address int
	}{
		{"both", kids, guests, 1, 2},
		{"only the target's", kids, 1, 1, 2},
		{"only the ghost's", 1, guests, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPolicyFixture(t)
			f.macs[ip1] = macA
			known, ghost := f.resolve(ip1, t0), f.resolve(ip2, t0)
			f.setPolicy(known, tc.known)
			f.setPolicy(ghost, tc.ghost)
			f.wantPolicy(ip2, tc.ghost)
			f.macs[ip2] = macA
			f.resolve(ip2, t0)
			f.wantDevices(1)
			delete(f.macs, ip2) // by the address too
			for _, f := range []*fixture{f, f.reloaded()} {
				f.wantPolicy(ip1, tc.known)
				f.wantPolicy(ip2, tc.known)
				f.wantHeld(tc.macs, tc.address)
			}
		})
	}
}

func TestPolicyRemoved(t *testing.T) {
	f := newPolicyFixture(t)
	f.macs[ip1] = macA
	a, b := f.resolve(ip1, t0), f.resolve(ip2, t0)
	f.setPolicy(a, kids)
	f.setPolicy(b, guests)
	f.exec(`DELETE FROM policy WHERE id = ?`, kids)
	f.PolicyRemoved(kids)
	for _, f := range []*fixture{f, f.reloaded()} {
		f.wantPolicy(ip1, filter.DefaultPolicy)
		f.wantPolicy(ip2, guests)
		f.wantHeld(0, 1)
	}
}

// A deleted device leaves no policy behind, neither for its addresses nor for the next device with its id.
func TestPolicy_deletedDevice(t *testing.T) {
	t.Run("forgotten", func(t *testing.T) {
		f := newPolicyFixture(t)
		f.macs[ip1] = macA
		id := f.resolve(ip1, t0)
		f.setPolicy(id, kids)
		f.exec(`DELETE FROM device WHERE id = ?`, id)
		f.Forget(id)
		f.wantHeld(0, 0)
		f.resolve(ip1, t0)
		f.wantPolicy(ip1, filter.DefaultPolicy)
	})
	t.Run("id reused", func(t *testing.T) {
		f := newPolicyFixture(t)
		id := f.resolve(ip1, t0)
		f.setPolicy(id, kids)
		f.exec(`DELETE FROM device WHERE id = ?`, id)
		if got := f.resolve(ip2, t0); got != id {
			t.Fatalf("id %d not reused, got %d", id, got)
		}
		f.wantPolicy(ip1, filter.DefaultPolicy)
		f.wantPolicy(ip2, filter.DefaultPolicy)
	})
}

func TestSetPolicy_refuses(t *testing.T) {
	f := newPolicyFixture(t)
	id := f.resolve(ip1, t0)
	f.setPolicy(id, kids)
	if err := f.SetPolicy(t.Context(), 99, guests); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
	if err := f.SetPolicy(t.Context(), id, 99); !errors.Is(err, ErrUnknownPolicy) {
		t.Errorf("unknown policy: %v", err)
	}
	f.wantPolicy(ip1, kids)
}

// The DNS path must not wait for the database work Devices.mu is held over.
func TestPolicy_doesNotWait(t *testing.T) {
	f := newPolicyFixture(t)
	f.setPolicy(f.resolve(ip1, t0), kids)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wantPolicy(ip1, kids) // hangs if it takes the lock
}

func TestPolicy_concurrent(t *testing.T) {
	f := newPolicyFixture(t)
	id := f.resolve(ip1, t0)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			if err := f.SetPolicy(t.Context(), id, 1+int64(i%3)); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if p := f.Policy(ip1); p < 1 || p > 3 {
				t.Errorf("policy = %d", p)
			}
		})
	}
	wg.Wait()
	f.wantPolicy(ip1, query[int64](f, `SELECT coalesce(policy_id, 1) FROM device`))
}

func TestLoad_invalidAddress(t *testing.T) {
	f := newPolicyFixture(t)
	f.opt.Log = slog.New(slog.DiscardHandler)
	f.exec(`INSERT INTO device (id, mac, policy_id, first_seen, last_seen) VALUES (1, ?, ?, 1, 1)`, macA, kids)
	f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES (?, 1, 1, 1, 'seen')`, macA)
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('nonsense', 1, 1)`)
	f.macs[ip1] = macA
	f.reloaded().wantPolicy(ip1, kids)
}

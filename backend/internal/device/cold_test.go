package device

import (
	"errors"
	"testing"
	"time"
)

func (f *fixture) pruneAt(now time.Time) {
	f.t.Helper()
	if err := f.prune(f.t.Context(), now); err != nil {
		f.t.Fatal(err)
	}
}

func TestPrune(t *testing.T) {
	f := newFixture(t)
	var removed []int64
	f.opt.Removed = func(id int64) { removed = append(removed, id) }
	f.macs[ip1] = macA
	cold := f.resolve(ip1, t0)
	f.exec(`INSERT INTO normal (device_id, kind, source, created_at, last_seen) VALUES (?, 'beacon', 'learned', 1, 1)`, cold)
	f.resolve(ip2, t0.Add(time.Hour))

	f.pruneAt(t0.Add(profileAge))
	f.wantDevices(2)
	f.pruneAt(t0.Add(profileAge + time.Minute))
	f.wantDevices(1)
	if len(removed) != 1 || removed[0] != cold {
		t.Errorf("told of %v, want %d", removed, cold)
	}
	// Not from the cache: that one is gone.
	if id := f.resolve(ip1, t0.Add(profileAge+time.Minute)); id <= cold {
		t.Errorf("back as device %d, want a new one", id)
	}
	f.wantDevices(2)
}

func TestPrune_keepsAsLongAsTheHistory(t *testing.T) {
	f := newFixture(t)
	f.resolve(ip1, t0)
	const year = 365 * 24 * time.Hour
	f.SetKeep(year)
	f.pruneAt(t0.Add(year))
	f.wantDevices(1)
	f.SetKeep(24 * time.Hour) // never less than the profile
	f.pruneAt(t0.Add(profileAge))
	f.wantDevices(1)
	f.pruneAt(t0.Add(profileAge + time.Minute))
	f.wantDevices(0)
}

func TestPrune_nothingIsLost(t *testing.T) {
	const incident = `INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen)
		VALUES (?, 'a.example', 'threat', '`
	const signal = `INSERT INTO signal (device_id, kind, first_seen, last_seen, state) VALUES (?, 'beacon', 1, 1, '`
	for name, change := range map[string]string{
		"open incident":      incident + `open', 1, 1, 1)`,
		"resolved incident":  incident + `resolved', 1, 1, 1)`,
		"open signal":        signal + `open')`,
		"dismissed signal":   signal + `dismissed')`,
		"expired signal":     signal + `expired')`,
		"named":              `UPDATE device SET name = 'x', name_owner = 1 WHERE id = ?`,
		"policy":             `UPDATE device SET policy_id = 1 WHERE id = ?`,
		"muted":              `UPDATE device SET muted_until = 9e15 WHERE id = ?`,
		"frozen":             `UPDATE device SET frozen_at = 1 WHERE id = ?`,
		"banned":             `UPDATE device SET banned_at = 1 WHERE id = ?`,
		"said different":     `UPDATE device SET same_as_off = 1 WHERE id = ?`,
		"merged by the user": `UPDATE device_mac SET joined = 'owner' WHERE device_id = ?`,
		"merged without a MAC": `WITH id AS (SELECT ? AS id) INSERT INTO device_addr (ip, device_id, last_seen)
			SELECT 'fd00:1::9', id, 1 FROM id`,
		"restored": `UPDATE device SET last_seen = 0 WHERE id = ?`,
		"declared normal": `INSERT INTO normal (device_id, kind, source, created_at, last_seen)
			VALUES (?, 'beacon', 'owner', 1, 1)`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			if name != "merged without a MAC" {
				f.macs[ip1] = macA
			}
			id := f.resolve(ip1, t0)
			f.exec(change, id)
			f.pruneAt(t0.Add(10 * profileAge))
			f.wantDevices(1)
			// Raised between the look and the deletion: checked again.
			err := f.removeBy(t.Context(), id, removeColdSQL, t0.Add(9*profileAge).UnixMilli(), t0.Add(10*profileAge).UnixMilli())
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("removed: %v", err)
			}
			f.wantDevices(1)
			if got := f.resolve(ip1, t0); got != id {
				t.Errorf("now device %d, want %d", got, id)
			}
		})
	}
}

// Package device recognises the device behind an asking address: by its MAC where the neighbour table knows it, so a
// device with several or changing addresses stays one, by the address itself otherwise.
package device

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/filter"
)

const (
	// stampEvery is how far last_seen may lag: a write per query would be far more than it is worth.
	stampEvery = time.Minute
	// maxCached bounds the cache: a device with privacy extensions takes new IPv6 addresses for ever.
	maxCached = 4096
	// keyLastID holds the highest device id Remove ever deleted: SQLite would give it to the next device, and whoever
	// still holds it, an event on its way or an open page, would mean that one.
	keyLastID = "last_device_id"
)

// Options configures Devices.
type Options struct {
	DB  *sql.DB
	MAC func(netip.Addr) (mac string, ok bool) // the neighbour table; nil: never known
	// PTR is the reverse lookup, nil for no names. ok false is an answer: the address has no name. After an err it is
	// asked again soon.
	PTR func(ctx context.Context, ip netip.Addr) (name string, ok bool, err error)
	// Merged is told that device from became part of device to and is gone, once that is committed; nil: nobody is.
	// It must not call back into Devices: Resolve still holds the lock, so that from is not given to a new device
	// before Merged returns.
	Merged func(from, to int64)
	// Removed is told that Remove deleted a device, under the same rules as Merged.
	Removed func(id int64)
	Log     *slog.Logger
}

// Devices maps addresses to devices. Safe for concurrent use.
type Devices struct {
	opt Options

	// Held over the database work too, so the cache never disagrees with the order of the writes.
	mu    sync.Mutex
	cache map[netip.Addr]entry

	policies *policies // changed with mu held, like the cache; read without it
}

// New returns Devices on the database; Load fills in their policies.
func New(o Options) *Devices {
	return &Devices{opt: o, cache: make(map[netip.Addr]entry), policies: newPolicies()}
}

// Resolve returns the device of ip at time at, creating it on first sight, and stamps when device and address were
// last seen, at most once a minute. It writes to the database: never call it inside a transaction.
func (d *Devices) Resolve(ctx context.Context, ip netip.Addr, at time.Time) (int64, error) {
	if !ip.IsValid() {
		return 0, errors.New("resolve device: no address")
	}
	ip = ip.Unmap().WithZone("")
	mac := ""
	if d.opt.MAC != nil {
		if m, ok := d.opt.MAC(ip); ok {
			mac = m
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	// An unknown MAC says nothing: the neighbour table lags and forgets.
	if e, ok := d.cache[ip]; ok && (mac == "" || mac == e.mac) {
		if at.Sub(e.stamped).Abs() < stampEvery {
			return e.id, nil
		}
		live, err := d.stamp(ctx, ip, e.id, at)
		if err != nil {
			return 0, fmt.Errorf("stamp device: %w", err)
		}
		if live {
			e.stamped = at
			d.cache[ip] = e
			return e.id, nil
		}
		// Deleted since.
		d.forget(e.id)
	}

	e, stale, err := d.lookup(ctx, ip, mac, at)
	if err != nil {
		return 0, fmt.Errorf("resolve device: %w", err)
	}
	if stale != 0 {
		d.forget(stale)
	}
	d.policies.set(e.id, e.policy, e.mac, ip)
	if _, ok := d.cache[ip]; !ok && len(d.cache) >= maxCached {
		for k := range d.cache { // any one: a miss costs one transaction
			delete(d.cache, k)
			break
		}
	}
	d.cache[ip] = e
	// A new device is stale under its own id, a merged one under another.
	if stale != 0 && stale != e.id && d.opt.Merged != nil {
		d.opt.Merged(stale, e.id)
	}
	return e.id, nil
}

// Remove deletes a device with all that is known of it; its queries stay in the log without a device. When it asks
// again it is a new one.
func (d *Devices) Remove(ctx context.Context, id int64) error {
	d.mu.Lock() // a Resolve in between would keep the id in the cache
	defer d.mu.Unlock()
	err := d.remove(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return err
	}
	if err != nil {
		return fmt.Errorf("remove device: %w", err)
	}
	d.forget(id)
	if d.opt.Removed != nil {
		d.opt.Removed(id)
	}
	return nil
}

func (d *Devices) remove(ctx context.Context, id int64) error {
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// The foreign keys take the rest along.
	res, err := tx.ExecContext(ctx, `DELETE FROM device WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, CAST(? AS TEXT)) ON CONFLICT (key)
		DO UPDATE SET value = CAST(max(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER)) AS TEXT)`,
		keyLastID, id); err != nil {
		return err
	}
	return tx.Commit()
}

// Forget drops what is cached of a device, its policy too. Whoever deletes one other than by Remove, or finds it gone
// by a foreign-key failure, calls it; Resolve alone notices only at the next stamp.
func (d *Devices) Forget(id int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.forget(id)
}

func (d *Devices) forget(id int64) {
	for ip, e := range d.cache {
		if e.id == id {
			delete(d.cache, ip)
		}
	}
	d.policies.drop(func(a assigned) bool { return a.device == id })
}

// stamp notes that a cached address was seen; live is false when the database no longer maps it to the device.
func (d *Devices) stamp(ctx context.Context, ip netip.Addr, id int64, at time.Time) (live bool, err error) {
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE device_addr SET last_seen = max(last_seen, ?) WHERE ip = ? AND device_id = ?`,
		at.UnixMilli(), ip.String(), id)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	if err := seen(ctx, tx, id, at); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// lookup finds or creates the device of ip and maps the address to it. mac is "" when unknown. What is cached of the
// device stale, 0 for none, no longer holds.
func (d *Devices) lookup(ctx context.Context, ip netip.Addr, mac string, at time.Time) (e entry, stale int64, err error) {
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return entry{}, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	e.stamped = at
	err = tx.QueryRowContext(ctx, `SELECT d.id, coalesce(d.mac, '') FROM device_addr a JOIN device d ON d.id = a.device_id
		WHERE a.ip = ?`, ip.String()).Scan(&e.id, &e.mac)
	mapped := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return entry{}, 0, err
	}

	var ghost int64 // the device without a MAC that lost ip to the one with it
	if !mapped || (mac != "" && mac != e.mac) {
		create := true
		if mac != "" {
			var id int64
			err := tx.QueryRowContext(ctx, `SELECT id FROM device WHERE mac = ?`, mac).Scan(&id)
			switch {
			case err == nil:
				if mapped && e.mac == "" {
					ghost = e.id
				}
				e.id, create = id, false
			case !errors.Is(err, sql.ErrNoRows):
				return entry{}, 0, err
			case mapped && e.mac == "":
				// The device known by this address only: now it has a MAC.
				if _, err := tx.ExecContext(ctx, `UPDATE device SET mac = ? WHERE id = ?`, mac, e.id); err != nil {
					return entry{}, 0, err
				}
				create = false
			}
		}
		if create {
			err := tx.QueryRowContext(ctx, `INSERT INTO device (id, mac, first_seen, last_seen) VALUES (1 + max(
				coalesce((SELECT max(id) FROM device), 0),
				coalesce((SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?), 0)), nullif(?, ''), ?, ?)
				RETURNING id`, keyLastID, mac, at.UnixMilli(), at.UnixMilli()).Scan(&e.id)
			if err != nil {
				return entry{}, 0, err
			}
			// The id of a merged device may be given again: its addresses must not turn into the new one's.
			stale = e.id
		}
		e.mac = mac
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES (?, ?, ?)
		ON CONFLICT (ip) DO UPDATE SET device_id = excluded.device_id, last_seen = max(last_seen, excluded.last_seen)`,
		ip.String(), e.id, at.UnixMilli()); err != nil {
		return entry{}, 0, err
	}
	if err := seen(ctx, tx, e.id, at); err != nil {
		return entry{}, 0, err
	}
	if ghost != 0 {
		merged, err := merge(ctx, tx, ghost, e.id)
		if err != nil {
			return entry{}, 0, fmt.Errorf("merge devices: %w", err)
		}
		if merged {
			stale = ghost
		}
	}
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(policy_id, ?) FROM device WHERE id = ?`, filter.DefaultPolicy, e.id).
		Scan(&e.policy); err != nil {
		return entry{}, 0, err
	}
	return e, stale, tx.Commit()
}

// merge moves all that is known of device from to device to and deletes it, unless it still has an address. The two
// are one: a known device was taken for a new one while the neighbour table did not hold its new address yet. to keeps
// its policy, whatever that of from was, and its name unless only that of from is the owner's.
func merge(ctx context.Context, tx *sql.Tx, from, to int64) (merged bool, err error) {
	var left bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_addr WHERE device_id = ?)`, from).
		Scan(&left); err != nil || left {
		return false, err
	}
	for _, q := range []string{
		// Only one incident per name may be open: the older device's takes in the other. notified_at too, or the next
		// hit sends the same message again; notified_passed tells what that message said, so it comes from the same side.
		`UPDATE incident SET count = incident.count + f.count, first_seen = min(incident.first_seen, f.first_seen),
			last_seen = max(incident.last_seen, f.last_seen),
			passed_at = nullif(max(coalesce(incident.passed_at, 0), coalesce(f.passed_at, 0)), 0),
			notified_at = nullif(max(coalesce(incident.notified_at, 0), coalesce(f.notified_at, 0)), 0),
			notified_passed = iif(coalesce(f.notified_at, 0) > coalesce(incident.notified_at, 0),
				f.notified_passed, incident.notified_passed),
			explanation = coalesce(incident.explanation, f.explanation)
			FROM incident f WHERE incident.device_id = ?2 AND incident.state = 'open'
			AND f.device_id = ?1 AND f.state = 'open' AND f.indicator = incident.indicator`,
		// A notification still on its way would go down with its incident.
		`UPDATE delivery SET incident_id = t.id FROM incident f JOIN incident t ON t.indicator = f.indicator
			WHERE delivery.incident_id = f.id AND f.device_id = ?1 AND f.state = 'open'
			AND t.device_id = ?2 AND t.state = 'open'`,
		// The signals behind it would lose their incident.
		`UPDATE signal SET incident_id = t.id FROM incident f JOIN incident t ON t.indicator = f.indicator
			WHERE signal.incident_id = f.id AND f.device_id = ?1 AND f.state = 'open'
			AND t.device_id = ?2 AND t.state = 'open'`,
		`DELETE FROM incident WHERE device_id = ?1 AND state = 'open'
			AND indicator IN (SELECT indicator FROM incident WHERE device_id = ?2 AND state = 'open')`,
		`UPDATE incident SET device_id = ?2 WHERE device_id = ?1`,
		`UPDATE query SET device_id = ?2 WHERE device_id = ?1`,
		// What both devices have is folded into the row of to first; OR IGNORE then leaves the other's row behind, and
		// it goes down with its device.
		`UPDATE device_domain SET first_seen = min(device_domain.first_seen, f.first_seen),
			last_seen = max(device_domain.last_seen, f.last_seen), queries = device_domain.queries + f.queries
			FROM device_domain f WHERE device_domain.device_id = ?2 AND f.device_id = ?1
			AND f.domain = device_domain.domain`,
		`UPDATE OR IGNORE device_domain SET device_id = ?2 WHERE device_id = ?1`,
		// digested_at too, or the next digest tells of the signal again. One that counts on either side still counts;
		// one that waits for its verdict does not yet, and leaves the other damped.
		`UPDATE signal SET count = signal.count + f.count, first_seen = min(signal.first_seen, f.first_seen),
			last_seen = max(signal.last_seen, f.last_seen),
			digested_at = nullif(max(coalesce(signal.digested_at, 0), coalesce(f.digested_at, 0)), 0),
			damped = iif((signal.counted_at IS NOT NULL AND signal.damped = 0)
				OR (f.counted_at IS NOT NULL AND f.damped = 0), 0, max(signal.damped, f.damped)),
			counted_at = coalesce(min(signal.counted_at, f.counted_at), signal.counted_at, f.counted_at),
			verdict = coalesce(signal.verdict, f.verdict),
			verdict_at = iif(signal.verdict IS NULL, f.verdict_at, signal.verdict_at)
			FROM signal f WHERE signal.device_id = ?2 AND signal.state = 'open'
			AND f.device_id = ?1 AND f.state = 'open' AND f.kind = signal.kind AND f.subject = signal.subject`,
		`UPDATE OR IGNORE signal SET device_id = ?2 WHERE device_id = ?1`,
		// What a device learned in its first days must not silence a detector on one that finished learning.
		`DELETE FROM normal WHERE device_id = ?1 AND source = 'learned'
			AND EXISTS (SELECT 1 FROM device WHERE id = ?1 AND learned_at IS NULL)
			AND EXISTS (SELECT 1 FROM device WHERE id = ?2 AND learned_at IS NOT NULL)`,
		`UPDATE normal SET source = iif(f.source = 'owner', 'owner', normal.source),
			created_at = min(normal.created_at, f.created_at), last_seen = max(normal.last_seen, f.last_seen)
			FROM normal f WHERE normal.device_id = ?2 AND f.device_id = ?1
			AND f.kind = normal.kind AND f.subject = normal.subject`,
		`UPDATE OR IGNORE normal SET device_id = ?2 WHERE device_id = ?1`,
		`UPDATE device SET queries = device.queries + f.queries, blocked = device.blocked + f.blocked,
			first_seen = min(device.first_seen, coalesce(nullif(f.first_seen, 0), device.first_seen)), last_seen = max(device.last_seen, f.last_seen),
			muted_until = nullif(max(coalesce(device.muted_until, 0), coalesce(f.muted_until, 0)), 0),
			learned_at = coalesce(min(device.learned_at, f.learned_at), device.learned_at, f.learned_at),
			active_days = max(device.active_days, f.active_days),
			last_active_day = nullif(max(coalesce(device.last_active_day, 0), coalesce(f.last_active_day, 0)), 0),
			kind = iif(device.kind = '', f.kind, device.kind),
			kind_at = iif(device.kind = '', f.kind_at, device.kind_at),
			name = iif(device.name_owner = 0 AND f.name_owner = 1, f.name, device.name),
			name_owner = max(device.name_owner, f.name_owner)
			FROM device f WHERE device.id = ?2 AND f.id = ?1`,
	} {
		if _, err := tx.ExecContext(ctx, q, from, to); err != nil {
			return false, err
		}
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM device WHERE id = ?`, from)
	return err == nil, err
}

// seen never moves last_seen back: events do not arrive in order. A restored device has 0 for both until it asks.
func seen(ctx context.Context, tx *sql.Tx, id int64, at time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE device SET first_seen = iif(first_seen = 0, ?1, first_seen),
		last_seen = max(last_seen, ?1) WHERE id = ?2`, at.UnixMilli(), id)
	return err
}

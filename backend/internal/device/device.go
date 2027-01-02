// Package device recognises the device behind an asking address: by its MACs where the neighbour table knows them, so a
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
	"sync/atomic"
	"time"

	"github.com/trick77/homeguard/internal/filter"
)

const (
	// stampEvery is how far last_seen may lag: a write per query would be far more than it is worth.
	stampEvery = time.Minute
	// unknownAfter is the pause after which Unknown is told again.
	unknownAfter = 5 * time.Minute
	// maxCached bounds the cache: a device with privacy extensions takes new IPv6 addresses for ever.
	maxCached = 4096
	// keyLastID holds the highest device id Remove or a merge ever deleted: SQLite would give it to the next device, and
	// whoever still holds it, an event on its way or an open page, would mean that one.
	keyLastID = "last_device_id"
)

// How a MAC came to its device.
const (
	JoinedSeen  = "seen"  // the device asked under it
	JoinedName  = "name"  // merged by itself, through the device's name
	JoinedOwner = "owner" // merged by the owner
)

// Options configures Devices.
type Options struct {
	DB  *sql.DB
	MAC func(netip.Addr) (mac string, ok bool) // the neighbour table; nil: never known
	// PTR is the reverse lookup, nil for no names. ok false is an answer: the address has no name. After an err it is
	// asked again soon.
	PTR func(ctx context.Context, ip netip.Addr) (name string, ok bool, err error)
	// Announced asks the device itself for its name, nil: never asked. ok and err mean the same as for PTR.
	Announced func(ctx context.Context, ip netip.Addr) (name string, ok bool, err error)
	// Merged is told that device from became part of device to and is gone, once that is committed; nil: nobody is.
	// It must not call back into Devices: the lock is still held, so that no query is answered with another device
	// before Merged returns. It may write to the database.
	Merged func(from, to int64)
	// Removed is told that Remove deleted a device, under the same rules as Merged.
	Removed func(id int64)
	// Unknown is told when a device asks from an address without a MAC, at first and after a pause: it is awake now and
	// can tell whose the address is, see Told. Under the same rules as Merged; nil: nobody is told.
	Unknown func()
	// Flush writes the domains of the devices' profiles that are not in the database yet, before Freeze copies them;
	// nil: there are none.
	Flush func(ctx context.Context) error
	Log   *slog.Logger
}

// Devices maps addresses to devices. Safe for concurrent use.
type Devices struct {
	opt Options

	// Held over the database work too, so the cache never disagrees with the order of the writes.
	mu    sync.Mutex
	cache map[netip.Addr]entry
	// asked is when a device last asked, by its id: last_seen lags, and a merge by name goes by who still asks.
	asked map[int64]time.Time

	// Changed with mu held, like the cache; read without it.
	policies *policies
	frozen   *frozen

	naming naming

	told map[netip.Addr]told // see Told; guarded by mu
	keep atomic.Int64        // a time.Duration, see SetKeep
}

// New returns Devices on the database; Load fills in their policies and which are frozen.
func New(o Options) *Devices {
	d := &Devices{
		opt: o, cache: make(map[netip.Addr]entry), asked: make(map[int64]time.Time), policies: newPolicies(),
		frozen: newFrozen(), naming: newNaming(), told: make(map[netip.Addr]told),
	}
	d.SetKeep(0)
	return d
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
			d.noteAsked(e.id, at)
			return e.id, nil
		}
		live, err := d.stamp(ctx, ip, e.id, mac, at)
		if err != nil {
			return 0, fmt.Errorf("stamp device: %w", err)
		}
		if live {
			if mac == "" && e.mac == "" && at.Sub(e.stamped) >= unknownAfter {
				d.unknown() // a phone, say: awake for a moment only
			}
			e.stamped = at
			d.cache[ip] = e
			d.noteAsked(e.id, at)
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
		if stale != e.id { // merged
			d.noteAsked(e.id, d.asked[stale])
		}
		d.forget(stale)
	}
	d.noteAsked(e.id, at)
	d.policies.set(e.id, e.policy, []string{e.mac}, ip)
	d.frozen.learned(e.id, e.mac)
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
	if stale == e.id {
		d.naming.wakeUp() // it has just asked, so it is awake and can tell its name
		if mac == "" {
			d.unknown()
		}
	}
	return e.id, nil
}

func (d *Devices) unknown() {
	if d.opt.Unknown != nil {
		d.opt.Unknown()
	}
}

// noteAsked notes that a device asked at a time. Never back: events do not arrive in order.
func (d *Devices) noteAsked(id int64, at time.Time) {
	last, ok := d.asked[id]
	if !at.After(last) {
		return
	}
	if !ok && len(d.asked) >= maxCached {
		for k := range d.asked { // any one: last_seen stands in, a minute behind
			delete(d.asked, k)
			break
		}
	}
	d.asked[id] = at
}

// Merge makes device from part of device to, which keeps its id, its policy, whether it is banned, whether and to what
// it is frozen and, unless only from has one the owner chose, its name. joined says who found them to be one: JoinedName
// or JoinedOwner. It writes to the database: never call it inside a transaction.
func (d *Devices) Merge(ctx context.Context, from, to int64, joined string) error {
	if from == to {
		return fmt.Errorf("%w: a device cannot be merged with itself", ErrInvalid)
	}
	d.mu.Lock() // a Resolve in between would keep from in the cache
	defer d.mu.Unlock()
	k, err := d.mergeStored(ctx, from, to, joined)
	if errors.Is(err, ErrNotFound) {
		return err
	}
	if err != nil {
		return fmt.Errorf("merge devices: %w", err)
	}
	d.afterMerge(merged{from: from, to: to, known: k}, to)
	return nil
}

// afterMerge brings the memory in line with a committed merge and tells that m.from is part of device into, which is
// m.to or what that was merged into itself. Called with mu held since before the merge.
func (d *Devices) afterMerge(m merged, into int64) {
	// Before from is forgotten: a query in between must not find its MACs in the default policy.
	d.policies.set(m.to, m.known.policy, m.known.macs, m.known.ips...)
	d.frozen.set(m.to, m.known.frozen, m.known.banned, m.known.macs)
	d.noteAsked(m.to, d.asked[m.from])
	d.forget(m.from)
	d.uncache(m.to)
	if d.opt.Merged != nil {
		d.opt.Merged(m.from, into)
	}
}

// mergeStored merges in the database and returns what to is known by then.
func (d *Devices) mergeStored(ctx context.Context, from, to int64, joined string) (known, error) {
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return known{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM device WHERE id IN (?, ?)`, from, to).Scan(&n); err != nil {
		return known{}, err
	}
	if n != 2 {
		return known{}, ErrNotFound
	}
	if err := merge(ctx, tx, from, to, joined); err != nil {
		return known{}, err
	}
	k, err := d.known(ctx, tx, to)
	if err != nil {
		return known{}, err
	}
	return k, tx.Commit()
}

// Remove deletes a device with all that is known of it; its queries stay in the log without a device. When it asks
// again it is a new one.
func (d *Devices) Remove(ctx context.Context, id int64) error {
	return d.removeBy(ctx, id, `DELETE FROM device WHERE id = ?1`)
}

// removeBy removes a device by a statement that deletes the one with id ?1, or none: then ErrNotFound. args are the
// others of the statement, from ?2.
func (d *Devices) removeBy(ctx context.Context, id int64, statement string, args ...any) error {
	d.mu.Lock() // a Resolve in between would keep the id in the cache
	defer d.mu.Unlock()
	err := d.remove(ctx, id, statement, args)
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

func (d *Devices) remove(ctx context.Context, id int64, statement string, args []any) error {
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// When it asked goes with it: without this it would count at once as one that is online and never asked.
	if _, err := tx.ExecContext(ctx, `UPDATE neighbour SET first_seen = last_seen
		WHERE mac IN (SELECT mac FROM device_mac WHERE device_id = ?)`, id); err != nil {
		return err
	}
	// The foreign keys take the rest along.
	res, err := tx.ExecContext(ctx, statement, append([]any{id}, args...)...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	if err := retire(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

// retire keeps the id of a deleted device from being given again.
func retire(ctx context.Context, tx *sql.Tx, id int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, CAST(? AS TEXT)) ON CONFLICT (key)
		DO UPDATE SET value = CAST(max(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER)) AS TEXT)`, keyLastID, id)
	return err
}

// Forget drops what is held in memory of a device, its policy too. Whoever deletes one other than by Remove, or finds
// it gone by a foreign-key failure, calls it; Resolve alone notices only at the next stamp.
func (d *Devices) Forget(id int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.forget(id)
}

func (d *Devices) forget(id int64) {
	d.uncache(id)
	delete(d.asked, id)
	d.naming.drop(id)
	d.policies.drop(func(a assigned) bool { return a.device == id })
	d.frozen.drop(id)
}

func (d *Devices) uncache(id int64) {
	for ip, e := range d.cache {
		if e.id == id {
			delete(d.cache, ip)
		}
	}
}

// stamp notes that a cached address was seen, under mac, "" for unknown; live is false when the database no longer maps
// it to the device.
func (d *Devices) stamp(ctx context.Context, ip netip.Addr, id int64, mac string, at time.Time) (live bool, err error) {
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
	if err := seen(ctx, tx, id, mac, at); err != nil {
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

	e.mac, e.stamped = mac, at
	var hasMAC bool // the device the address is mapped to
	err = tx.QueryRowContext(ctx, `SELECT device_id, EXISTS (SELECT 1 FROM device_mac m WHERE m.device_id = a.device_id)
		FROM device_addr a WHERE a.ip = ?`, ip.String()).Scan(&e.id, &hasMAC)
	mapped := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return entry{}, 0, err
	}

	var ghost int64 // the device without a MAC that lost ip to the one with it
	create := !mapped
	if mac != "" {
		var id int64
		err := tx.QueryRowContext(ctx, `SELECT device_id FROM device_mac WHERE mac = ?`, mac).Scan(&id)
		switch {
		case err == nil:
			if mapped && !hasMAC {
				ghost = e.id
			}
			e.id, create = id, false
		case !errors.Is(err, sql.ErrNoRows):
			return entry{}, 0, err
		default:
			// A device known by this address only now has a MAC. One with another MAC is another device.
			create = !mapped || hasMAC
		}
	}
	if create && mac == "" {
		id, err := d.toldBy(ctx, tx, ip, at)
		if err != nil {
			return entry{}, 0, err
		}
		if id != 0 {
			e.id, create = id, false
		}
	}
	if create {
		err := tx.QueryRowContext(ctx, `INSERT INTO device (id, first_seen, last_seen) VALUES (1 + max(
			coalesce((SELECT max(id) FROM device), 0),
			coalesce((SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?), 0)), ?, ?)
			RETURNING id`, keyLastID, at.UnixMilli(), at.UnixMilli()).Scan(&e.id)
		if err != nil {
			return entry{}, 0, err
		}
		// The id of one deleted other than by Remove or a merge is given again: its addresses must not turn into the new
		// one's.
		stale = e.id
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES (?, ?, ?)
		ON CONFLICT (ip) DO UPDATE SET device_id = excluded.device_id, last_seen = max(last_seen, excluded.last_seen)`,
		ip.String(), e.id, at.UnixMilli()); err != nil {
		return entry{}, 0, err
	}
	if err := seen(ctx, tx, e.id, mac, at); err != nil {
		return entry{}, 0, err
	}
	if ghost != 0 {
		// The two are one: a known device was taken for a new one while the neighbour table did not hold its new address
		// yet. Not so when the other still has an address.
		var left bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_addr WHERE device_id = ?)`, ghost).
			Scan(&left); err != nil {
			return entry{}, 0, err
		}
		if !left {
			if err := merge(ctx, tx, ghost, e.id, JoinedSeen); err != nil {
				return entry{}, 0, fmt.Errorf("merge devices: %w", err)
			}
			stale = ghost
		}
	}
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(policy_id, ?) FROM device WHERE id = ?`, filter.DefaultPolicy, e.id).
		Scan(&e.policy); err != nil {
		return entry{}, 0, err
	}
	return e, stale, tx.Commit()
}

// merge moves all that is known of device from to device to and deletes it, with its frozen domains. to keeps its
// policy and whether it is frozen or banned, whatever from had, and its name unless only that of from is the owner's.
// The MACs of from are noted as joined.
func merge(ctx context.Context, tx *sql.Tx, from, to int64, joined string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE device_mac SET device_id = ?, joined = ? WHERE device_id = ?`,
		to, joined, from); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE device_addr SET device_id = ?2 WHERE device_id = ?1`,
		`UPDATE device_claim SET seen_at = max(device_claim.seen_at, f.seen_at)
			FROM device_claim f WHERE device_claim.device_id = ?2 AND f.device_id = ?1
			AND f.source = device_claim.source AND f.claim = device_claim.claim`,
		`UPDATE OR IGNORE device_claim SET device_id = ?2 WHERE device_id = ?1`,
		// One that was suggested to be to would be suggested to be itself.
		`UPDATE device SET same_as = iif(id = ?2, NULL, ?2), same_as_why = iif(id = ?2, '', same_as_why) WHERE same_as = ?1`,
		// Only one incident per name may be open: the older device's takes in the other. notified_at too, or the next
		// hit sends the same message again; notified_passed tells what that message said, so it comes from the same side.
		`UPDATE incident SET count = incident.count + f.count, first_seen = min(incident.first_seen, f.first_seen),
			last_seen = max(incident.last_seen, f.last_seen),
			passed_at = nullif(max(coalesce(incident.passed_at, 0), coalesce(f.passed_at, 0)), 0),
			notified_at = nullif(max(coalesce(incident.notified_at, 0), coalesce(f.notified_at, 0)), 0),
			notified_passed = iif(coalesce(f.notified_at, 0) > coalesce(incident.notified_at, 0),
				f.notified_passed, incident.notified_passed),
			notified_with = iif(coalesce(f.notified_at, 0) > coalesce(incident.notified_at, 0),
				f.notified_with, incident.notified_with),
			held = max(incident.held, f.held), -- or its notification would never go out
			explanation = coalesce(incident.explanation, f.explanation)
			FROM incident f WHERE incident.device_id = ?2 AND incident.state = 'open'
			AND f.device_id = ?1 AND f.state = 'open' AND f.indicator = incident.indicator`,
		// A notification still on its way would go down with its incident.
		`UPDATE delivery SET incident_id = t.id FROM incident f JOIN incident t ON t.indicator = f.indicator
			WHERE delivery.incident_id = f.id AND f.device_id = ?1 AND f.state = 'open'
			AND t.device_id = ?2 AND t.state = 'open'`,
		// The others it told of go with it.
		`UPDATE incident SET notified_with = t.id FROM incident f JOIN incident t ON t.indicator = f.indicator
			WHERE incident.notified_with = f.id AND f.device_id = ?1 AND f.state = 'open'
			AND t.device_id = ?2 AND t.state = 'open'`,
		// The signals behind it would lose their incident.
		`UPDATE signal SET incident_id = t.id FROM incident f JOIN incident t ON t.indicator = f.indicator
			WHERE signal.incident_id = f.id AND f.device_id = ?1 AND f.state = 'open'
			AND t.device_id = ?2 AND t.state = 'open'`,
		`DELETE FROM incident WHERE device_id = ?1 AND state = 'open'
			AND indicator IN (SELECT indicator FROM incident WHERE device_id = ?2 AND state = 'open')`,
		`UPDATE incident SET device_id = ?2 WHERE device_id = ?1`,
		`UPDATE query SET device_id = ?2 WHERE device_id = ?1`,
		// The rows of from go down with it.
		`INSERT INTO device_hour (hour, device_id, queries, blocked)
			SELECT hour, ?2, queries, blocked FROM device_hour WHERE device_id = ?1
			ON CONFLICT (hour, device_id) DO UPDATE SET queries = queries + excluded.queries,
				blocked = blocked + excluded.blocked`,
		// What both devices have is folded into the row of to first; OR IGNORE then leaves the other's row behind, and
		// it goes down with its device.
		`UPDATE device_domain SET first_seen = min(device_domain.first_seen, f.first_seen),
			last_seen = max(device_domain.last_seen, f.last_seen), queries = device_domain.queries + f.queries
			FROM device_domain f WHERE device_domain.device_id = ?2 AND f.device_id = ?1
			AND f.domain = device_domain.domain`,
		`UPDATE OR IGNORE device_domain SET device_id = ?2 WHERE device_id = ?1`,
		`INSERT INTO device_peak (device_id, hour, domains) SELECT ?2, hour, domains FROM device_peak WHERE device_id = ?1
			ON CONFLICT (device_id, hour) DO UPDATE SET domains = max(domains, excluded.domains)`,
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
		// A guess says more than none, whoever's it is; else that of to stays.
		`DELETE FROM device_guess WHERE device_id = ?2 AND label = '' AND kind = ''
			AND EXISTS (SELECT 1 FROM device_guess WHERE device_id = ?1)`,
		`UPDATE OR IGNORE device_guess SET device_id = ?2 WHERE device_id = ?1`,
		`UPDATE device SET queries = device.queries + f.queries, blocked = device.blocked + f.blocked,
			first_seen = coalesce(min(nullif(device.first_seen, 0), nullif(f.first_seen, 0)),
				nullif(device.first_seen, 0), f.first_seen), last_seen = max(device.last_seen, f.last_seen),
			muted_until = nullif(max(coalesce(device.muted_until, 0), coalesce(f.muted_until, 0)), 0),
			learned_at = coalesce(min(device.learned_at, f.learned_at), device.learned_at, f.learned_at),
			active_days = max(device.active_days, f.active_days),
			last_active_day = nullif(max(coalesce(device.last_active_day, 0), coalesce(f.last_active_day, 0)), 0),
			kind = iif(device.kind = '', f.kind, device.kind),
			kind_at = iif(device.kind = '', f.kind_at, device.kind_at),
			name = iif(device.name_owner = 0 AND f.name_owner = 1, f.name, device.name),
			auto_name = iif(max(device.name_owner, f.name_owner) = 0, '', coalesce(
				nullif(iif(device.name_owner = 1, device.auto_name, device.name), ''),
				iif(f.name_owner = 1, f.auto_name, f.name))),
			name_owner = max(device.name_owner, f.name_owner),
			same_as_off = max(device.same_as_off, f.same_as_off),
			threat_notified_at = nullif(max(coalesce(device.threat_notified_at, 0), coalesce(f.threat_notified_at, 0)), 0),
			threat_notified_passed = iif(coalesce(f.threat_notified_at, 0) > coalesce(device.threat_notified_at, 0),
				f.threat_notified_passed, device.threat_notified_passed)
			FROM device f WHERE device.id = ?2 AND f.id = ?1`,
	} {
		if _, err := tx.ExecContext(ctx, q, from, to); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device WHERE id = ?`, from); err != nil {
		return err
	}
	if err := retire(ctx, tx, from); err != nil {
		return err
	}
	// Only now: device.mac is unique, and it may be the one from had.
	_, err := tx.ExecContext(ctx, `UPDATE device SET mac = (SELECT m.mac FROM device_mac m WHERE m.device_id = device.id
		ORDER BY m.last_seen DESC, m.mac = device.mac DESC, m.mac LIMIT 1) WHERE id = ?`, to)
	return err
}

// seen notes that a device asked at a time, under mac, "" for unknown, which is its own or nobody's yet. It never moves
// last_seen back: events do not arrive in order. What was restored has 0 for both times until it asks.
func seen(ctx context.Context, tx *sql.Tx, id int64, mac string, at time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE device SET first_seen = iif(first_seen = 0, ?1, first_seen),
		last_seen = max(last_seen, ?1) WHERE id = ?2`, at.UnixMilli(), id); err != nil || mac == "" {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined)
		VALUES (?1, ?2, ?3, ?3, ?4) ON CONFLICT (mac) DO UPDATE SET
		first_seen = iif(first_seen = 0, excluded.first_seen, first_seen), last_seen = max(last_seen, excluded.last_seen)`,
		mac, id, at.UnixMilli(), JoinedSeen); err != nil {
		return err
	}
	// device_mac is what counts: a device.mac left behind elsewhere must not make this one fail.
	if _, err := tx.ExecContext(ctx, `UPDATE device SET mac = NULL WHERE mac = ? AND id <> ?`, mac, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE device SET mac = ?1 WHERE id = ?2 AND mac IS NOT ?1
		AND ?3 >= (SELECT max(last_seen) FROM device_mac WHERE device_id = ?2)`, mac, id, at.UnixMilli())
	return err
}

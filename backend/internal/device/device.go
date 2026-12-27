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
)

const (
	// stampEvery is how far last_seen may lag: a write per query would be far more than it is worth.
	stampEvery = time.Minute
	// maxCached bounds the cache: a device with privacy extensions takes new IPv6 addresses for ever.
	maxCached = 4096
)

// Options configures Devices.
type Options struct {
	DB  *sql.DB
	MAC func(netip.Addr) (mac string, ok bool)                          // the neighbour table; nil: never known
	PTR func(ctx context.Context, ip netip.Addr) (name string, ok bool) // nil: no names
	Log *slog.Logger
}

// entry is what the database is known to hold for an address.
type entry struct {
	id      int64
	mac     string // "" for a device without one
	stamped time.Time
}

// Devices maps addresses to devices. Safe for concurrent use.
type Devices struct {
	opt Options

	// Held over the database work too, so the cache never disagrees with the order of the writes.
	mu    sync.Mutex
	cache map[netip.Addr]entry
}

// New returns Devices on the database.
func New(o Options) *Devices {
	return &Devices{opt: o, cache: make(map[netip.Addr]entry)}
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

	e, created, err := d.lookup(ctx, ip, mac, at)
	if err != nil {
		return 0, fmt.Errorf("resolve device: %w", err)
	}
	if created {
		// SQLite reuses the id of a deleted device: its addresses must not turn into the new one's.
		d.forget(e.id)
	}
	if _, ok := d.cache[ip]; !ok && len(d.cache) >= maxCached {
		for k := range d.cache { // any one: a miss costs one transaction
			delete(d.cache, k)
			break
		}
	}
	d.cache[ip] = e
	return e.id, nil
}

// Forget drops what is cached of a device. Whoever deletes one, or finds it gone by a foreign-key failure, calls it;
// Resolve alone notices only at the next stamp.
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

// lookup finds or creates the device of ip and maps the address to it. mac is "" when unknown.
func (d *Devices) lookup(ctx context.Context, ip netip.Addr, mac string, at time.Time) (e entry, created bool, err error) {
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return entry{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	e.stamped = at
	err = tx.QueryRowContext(ctx, `SELECT d.id, coalesce(d.mac, '') FROM device_addr a JOIN device d ON d.id = a.device_id
		WHERE a.ip = ?`, ip.String()).Scan(&e.id, &e.mac)
	mapped := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return entry{}, false, err
	}

	if !mapped || (mac != "" && mac != e.mac) {
		create := true
		if mac != "" {
			var id int64
			err := tx.QueryRowContext(ctx, `SELECT id FROM device WHERE mac = ?`, mac).Scan(&id)
			switch {
			case err == nil:
				e.id, create = id, false
			case !errors.Is(err, sql.ErrNoRows):
				return entry{}, false, err
			case mapped && e.mac == "":
				// The device known by this address only: now it has a MAC.
				if _, err := tx.ExecContext(ctx, `UPDATE device SET mac = ? WHERE id = ?`, mac, e.id); err != nil {
					return entry{}, false, err
				}
				create = false
			}
		}
		if create {
			err := tx.QueryRowContext(ctx, `INSERT INTO device (mac, first_seen, last_seen) VALUES (nullif(?, ''), ?, ?)
				RETURNING id`, mac, at.UnixMilli(), at.UnixMilli()).Scan(&e.id)
			if err != nil {
				return entry{}, false, err
			}
			created = true
		}
		e.mac = mac
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES (?, ?, ?)
		ON CONFLICT (ip) DO UPDATE SET device_id = excluded.device_id, last_seen = max(last_seen, excluded.last_seen)`,
		ip.String(), e.id, at.UnixMilli()); err != nil {
		return entry{}, false, err
	}
	if err := seen(ctx, tx, e.id, at); err != nil {
		return entry{}, false, err
	}
	return e, created, tx.Commit()
}

// seen never moves last_seen back: events do not arrive in order.
func seen(ctx context.Context, tx *sql.Tx, id int64, at time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE device SET last_seen = max(last_seen, ?) WHERE id = ?`, at.UnixMilli(), id)
	return err
}

package device

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	nameEvery = 2 * time.Minute
	// nameAge is how long a lookup's outcome holds, a name or none.
	nameAge     = 24 * time.Hour
	nameTimeout = 5 * time.Second
)

// Run names devices until ctx ends.
func (d *Devices) Run(ctx context.Context) {
	if d.opt.PTR == nil {
		<-ctx.Done()
		return
	}
	tick := time.NewTicker(nameEvery)
	defer tick.Stop()
	for {
		if err := d.nameDue(ctx, time.Now()); err != nil && ctx.Err() == nil {
			d.opt.Log.Warn("naming devices failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// nameDue looks up the name of every device not checked within nameAge.
func (d *Devices) nameDue(ctx context.Context, now time.Time) error {
	type due struct {
		id int64
		ip string
	}
	// Read to the end first: a lookup may take seconds, and the read would stay open all along.
	var devices []due
	// A device whose addresses all moved on has nothing to look up. With max() SQLite takes ip from the same row.
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT d.id, a.ip, max(a.last_seen) FROM device d
		JOIN device_addr a ON a.device_id = d.id
		WHERE d.name_checked_at IS NULL OR d.name_checked_at < ?
		GROUP BY d.id`, now.Add(-nameAge).UnixMilli())
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var v due
		var last int64
		if err := rows.Scan(&v.id, &v.ip, &last); err != nil {
			return err
		}
		devices = append(devices, v)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, v := range devices {
		ip, err := netip.ParseAddr(v.ip)
		if err != nil {
			d.opt.Log.Warn("device has an invalid address", "device", v.id, "err", err)
			continue
		}
		name, err := d.ptr(ctx, ip)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			// Not an outcome worth a day: the resolver may answer the next round.
			d.opt.Log.Debug("no answer about a device's name", "device", v.id, "err", err)
			continue
		}
		// Only while the address is still the device's: it may have moved, or the id been reused, during the lookup.
		if _, err := d.opt.DB.ExecContext(ctx, `UPDATE device SET name = coalesce(nullif(?, ''), name), name_checked_at = ?
			WHERE id = ? AND EXISTS (SELECT 1 FROM device_addr a WHERE a.ip = ? AND a.device_id = device.id)`,
			name, now.UnixMilli(), v.id, v.ip); err != nil {
			return fmt.Errorf("store name: %w", err)
		}
	}
	return nil
}

// ptr returns the name of ip, "" for none.
func (d *Devices) ptr(ctx context.Context, ip netip.Addr) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, nameTimeout)
	defer cancel()
	name, ok, err := d.opt.PTR(ctx, ip)
	if err != nil || !ok {
		return "", err
	}
	return strings.TrimSuffix(name, "."), nil
}

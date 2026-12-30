package device

import (
	"context"
	"database/sql"
	"net/netip"
	"time"
)

// Banned reports whether whoever asks from ip is a banned device. From memory only, and by MAC only, as Refused.
func (d *Devices) Banned(ip netip.Addr) bool {
	s := d.heldAt(ip)
	return s != nil && s.banned
}

// Ban has a device refused every name, until Unban. One that is banned already stays as it is.
func (d *Devices) Ban(ctx context.Context, id int64) error {
	return d.changeFrozen(ctx, id, "ban device", func(tx *sql.Tx) error {
		var banned bool
		if err := tx.QueryRowContext(ctx, `SELECT banned_at IS NOT NULL FROM device WHERE id = ?`, id).
			Scan(&banned); err != nil || banned {
			return err
		}
		visible, err := d.visible(ctx, tx, id)
		if err != nil {
			return err
		}
		if !visible[id] {
			return ErrNoMAC
		}
		return storeBanned(ctx, tx, id, true)
	})
}

// Unban lets a device ask again; one that is frozen stays so.
func (d *Devices) Unban(ctx context.Context, id int64) error {
	return d.changeFrozen(ctx, id, "unban device", func(tx *sql.Tx) error {
		return storeBanned(ctx, tx, id, false)
	})
}

// storeBanned notes since when a device is banned, now, or that it is not.
func storeBanned(ctx context.Context, tx *sql.Tx, id int64, banned bool) error {
	_, err := tx.ExecContext(ctx, `UPDATE device SET banned_at = ? WHERE id = ?`,
		sql.NullInt64{Int64: time.Now().UnixMilli(), Valid: banned}, id)
	return err
}

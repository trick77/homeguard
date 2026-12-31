package device

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/trick77/homeguard/internal/filter"
)

const (
	// toldFor is how long it counts that a device told an address: it may sleep when the next round asks.
	toldFor = time.Hour
	maxTold = 10_000
)

// told is the MAC of the device that told an address, which the neighbour table does not hold.
type told struct {
	mac string
	at  time.Time
}

// OnlyTold returns those of a device's addresses that are its own only because it says so: a freeze and a ban miss them.
func (d *Devices) OnlyTold(ips []string, now time.Time) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, s := range ips {
		ip, err := netip.ParseAddr(s)
		if err != nil || d.toldMAC(ip, now) == "" {
			continue
		}
		if d.opt.MAC != nil {
			if _, ok := d.opt.MAC(ip); ok {
				continue
			}
		}
		out = append(out, s)
	}
	return out
}

// Told takes in which MAC is behind addresses the neighbour table does not hold, as the devices tell it themselves, ""
// for one that several claim. A device known only by such an address is one with that MAC: it is merged into the device
// that has it, or, where that would give either something, only suggested to be the same. Unlike a name nobody else has
// the MAC, so the known one may go on asking meanwhile, under another address. Freeze and ban never go by it: they are
// enforced by the MAC the neighbour table has.
func (d *Devices) Told(ctx context.Context, macs map[netip.Addr]string, now time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for ip, t := range d.told {
		if now.Sub(t.at).Abs() > toldFor {
			delete(d.told, ip)
		}
	}
	for ip, mac := range macs {
		if mac == "" {
			delete(d.told, ip)
		} else if _, ok := d.told[ip]; ok || len(d.told) < maxTold {
			d.told[ip] = told{mac: mac, at: now}
		}
	}
	var errs []error
	for ip, mac := range macs {
		if mac == "" {
			continue
		}
		if err := d.join(ctx, ip, mac, now); err != nil {
			errs = append(errs, fmt.Errorf("find the device that told an address: %w", err))
		}
	}
	return errors.Join(errs...)
}

// join makes the device that has ip and no MAC part of the one with mac. Called with mu held.
func (d *Devices) join(ctx context.Context, ip netip.Addr, mac string, now time.Time) error {
	if d.opt.MAC != nil {
		if _, ok := d.opt.MAC(ip); ok {
			return nil // the next query says whose it is
		}
	}
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var from int64
	err = tx.QueryRowContext(ctx, `SELECT device_id FROM device_addr a WHERE ip = ?
		AND NOT EXISTS (SELECT 1 FROM device_mac m WHERE m.device_id = a.device_id)`, ip.String()).Scan(&from)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	to, gainless, ok, err := owner(ctx, tx, mac, now)
	if err != nil || !ok {
		return err
	}
	// What the owner named, or has more addresses than those told, may be more than this one device.
	var off, touched bool
	if err := tx.QueryRowContext(ctx, `SELECT d.same_as_off OR (SELECT same_as_off FROM device WHERE id = ?3),
			d.name_owner OR NOT (`+gainlessSQL+`) FROM device d WHERE d.id = ?4`,
		filter.DefaultPolicy, now.UnixMilli(), to, from).Scan(&off, &touched); err != nil || off {
		return err
	}
	others, err := d.elsewhere(ctx, tx, from, mac, now)
	if err != nil {
		return err
	}
	if touched || others || !gainless {
		if _, err := tx.ExecContext(ctx, `UPDATE device SET same_as = ? WHERE id = ?`, to, from); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := merge(ctx, tx, from, to, JoinedSeen); err != nil {
		return err
	}
	k, err := d.known(ctx, tx, to)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.afterMerge(merged{from: from, to: to, known: k}, to)
	return nil
}

// elsewhere reports whether a device has an address that the one with mac did not tell.
func (d *Devices) elsewhere(ctx context.Context, tx *sql.Tx, id int64, mac string, now time.Time) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT ip FROM device_addr WHERE device_id = ?`, id)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return false, err
		}
		ip, err := netip.ParseAddr(s)
		if err != nil || d.toldMAC(ip, now) != mac {
			return true, nil
		}
	}
	return false, rows.Err()
}

// toldMAC returns the MAC of the device that told ip lately, "" for none.
func (d *Devices) toldMAC(ip netip.Addr, now time.Time) string {
	if t, ok := d.told[ip]; ok && now.Sub(t.at).Abs() <= toldFor {
		return t.mac
	}
	return ""
}

// toldBy returns the device that an address nobody had yet belongs to, 0 for none: then it is a new device's.
func (d *Devices) toldBy(ctx context.Context, tx *sql.Tx, ip netip.Addr, now time.Time) (int64, error) {
	mac := d.toldMAC(ip, now)
	if mac == "" {
		return 0, nil
	}
	id, gainless, ok, err := owner(ctx, tx, mac, now)
	if err != nil || !ok || !gainless {
		return 0, err
	}
	var off bool
	if err := tx.QueryRowContext(ctx, `SELECT same_as_off FROM device WHERE id = ?`, id).Scan(&off); err != nil || off {
		return 0, err
	}
	return id, nil
}

// owner returns the device with a MAC, and whether being taken for it gives nothing.
func owner(ctx context.Context, tx *sql.Tx, mac string, now time.Time) (id int64, gainless, ok bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT d.id, `+gainlessSQL+` FROM device d
		WHERE d.id = (SELECT device_id FROM device_mac WHERE mac = ?3)`,
		filter.DefaultPolicy, now.UnixMilli(), mac).Scan(&id, &gainless)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, false, nil
	}
	return id, gainless, err == nil, err
}

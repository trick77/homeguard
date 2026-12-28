package device

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	nameEvery = 2 * time.Minute
	// nameAge is how long a lookup's outcome holds, a name or none.
	nameAge     = 24 * time.Hour
	nameTimeout = 5 * time.Second
	// The addresses worth a lookup: often only one has a name, a temporary IPv6 address never does.
	nameAddrAge  = 7 * 24 * time.Hour
	nameAddrsMax = 5

	maxNameRunes = 80 // of the owner's own
)

// ErrInvalid wraps what is wrong with a new name. The text is safe to show.
var ErrInvalid = errors.New("invalid input")

// Rename gives a device the owner's own name, which no lookup overwrites. "" takes it back: the device has no name
// until the next round of lookups.
func (d *Devices) Rename(ctx context.Context, id int64, name string) error {
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > maxNameRunes {
		return fmt.Errorf("%w: the name is longer than %d characters", ErrInvalid, maxNameRunes)
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("%w: the name has a control character", ErrInvalid)
	}
	// "" leaves a name that was looked up alone.
	res, err := d.opt.DB.ExecContext(ctx, `UPDATE device SET name = iif(?1 = '' AND name_owner = 0, name, ?1),
		name_owner = ?1 <> '', name_checked_at = iif(?1 = '', NULL, name_checked_at) WHERE id = ?2`, name, id)
	if err != nil {
		return fmt.Errorf("rename device: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("rename device: %w", err)
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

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
	// Read to the end first: a lookup may take seconds, and the read would stay open all along.
	due, err := d.unnamed(ctx, now)
	if err != nil {
		return err
	}
	for id, ips := range due {
		ip, name, ok := d.lookUp(ctx, id, ips)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !ok {
			continue
		}
		// Only while the address is still the device's: it may have moved, or the id been reused, during the lookup. The
		// owner may have named the device meanwhile, too.
		if _, err := d.opt.DB.ExecContext(ctx, `UPDATE device SET name = coalesce(nullif(?, ''), name), name_checked_at = ?
			WHERE id = ? AND name_owner = 0 AND EXISTS (SELECT 1 FROM device_addr a WHERE a.ip = ? AND a.device_id = device.id)`,
			name, now.UnixMilli(), id, ip); err != nil {
			return fmt.Errorf("store name: %w", err)
		}
	}
	return nil
}

// unnamed returns the addresses to ask about by device id, the most recent first. A device whose addresses all moved
// on is left out, and one the owner named.
func (d *Devices) unnamed(ctx context.Context, now time.Time) (map[int64][]string, error) {
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT id, ip FROM (
			SELECT d.id, a.ip, row_number() OVER (PARTITION BY d.id ORDER BY a.last_seen DESC, a.ip) AS n
			FROM device d JOIN device_addr a ON a.device_id = d.id
			WHERE d.name_owner = 0 AND (d.name_checked_at IS NULL OR d.name_checked_at < ?) AND a.last_seen >= ?)
		WHERE n <= ? ORDER BY id, n`, now.Add(-nameAge).UnixMilli(), now.Add(-nameAddrAge).UnixMilli(), nameAddrsMax)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[int64][]string)
	for rows.Next() {
		var (
			id int64
			ip string
		)
		if err := rows.Scan(&id, &ip); err != nil {
			return nil, err
		}
		out[id] = append(out[id], ip)
	}
	return out, rows.Err()
}

// lookUp asks about one device's addresses until one has a name, and returns that one. name is "" when none has one.
// ok is false without an outcome worth a day: no name, but not every address got an answer, the next round may.
func (d *Devices) lookUp(ctx context.Context, id int64, ips []string) (ip, name string, ok bool) {
	ok = true
	for _, ip := range ips {
		if ctx.Err() != nil {
			return "", "", false
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			d.opt.Log.Warn("device has an invalid address", "device", id, "err", err)
			ok = false
			continue
		}
		name, err := d.ptr(ctx, addr)
		if err != nil {
			d.opt.Log.Debug("no answer about a device's name", "device", id, "err", err)
			ok = false
			continue
		}
		if name != "" {
			return ip, name, true
		}
	}
	return ips[0], "", ok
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

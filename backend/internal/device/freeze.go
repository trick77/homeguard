package device

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/store"
)

var (
	// ErrLearning is a device that cannot be frozen yet.
	ErrLearning = errors.New("the device is still learning")
	// ErrNoMAC is a device that cannot be frozen or banned here: that goes by MAC only.
	ErrNoMAC = errors.New("its MAC address is not visible here")
	// ErrNotFrozen is a device that has no frozen domains to add to.
	ErrNotFrozen = errors.New("the device is not frozen")
)

// frozenSet is what a frozen or banned device may ask for. Never changed once in use, its MACs share it.
type frozenSet struct {
	device  int64
	domains map[string]struct{} // nil: it is not frozen
	banned  bool                // nothing at all, whatever domains says
}

// frozen answers Devices.Refused and Devices.Banned from memory, with a lock of its own for the reason policies has
// one. By MAC only: an address may be another device's by now, and that one must not be refused anything.
type frozen struct {
	mu       sync.RWMutex
	byMAC    map[string]*frozenSet
	byDevice map[int64]*frozenSet // for a MAC that is learned later
}

func newFrozen() *frozen {
	return &frozen{byMAC: map[string]*frozenSet{}, byDevice: map[int64]*frozenSet{}}
}

// set replaces what is held of a device by domains, nil for not frozen, and whether it is banned, under all of its MACs.
// Whatever device had those before has lost them.
func (f *frozen) set(device int64, domains map[string]struct{}, banned bool, macs []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropLocked(device)
	for _, mac := range macs {
		delete(f.byMAC, mac)
	}
	if domains == nil && !banned {
		return
	}
	s := &frozenSet{device: device, domains: domains, banned: banned}
	f.byDevice[device] = s
	for _, mac := range macs {
		f.byMAC[mac] = s
	}
}

// learned notes that a MAC, "" for none, is a device's.
func (f *frozen) learned(device int64, mac string) {
	if mac == "" {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.byDevice[device]; s != nil {
		f.byMAC[mac] = s
	} else {
		delete(f.byMAC, mac)
	}
}

func (f *frozen) drop(device int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropLocked(device)
}

func (f *frozen) dropLocked(device int64) {
	if f.byDevice[device] == nil {
		return
	}
	delete(f.byDevice, device)
	for mac, s := range f.byMAC {
		if s.device == device {
			delete(f.byMAC, mac)
		}
	}
}

// Refused reports whether whoever asks from ip is a frozen device and name outside its domains, and the domain to add
// for it. From memory only: it is called on every DNS query. While the neighbour table does not know the MAC, nothing
// is refused.
func (d *Devices) Refused(ip netip.Addr, name string) (domain string, refused bool) {
	s := d.heldAt(ip)
	if s == nil || s.domains == nil {
		return "", false
	}
	domain, ok := behaviour.Registrable(name)
	if !ok {
		return "", false
	}
	if _, ok := s.domains[domain]; ok {
		return "", false
	}
	return domain, true
}

// heldAt is what is held of the device that asks from ip, nil for nothing or while its MAC is not known.
func (d *Devices) heldAt(ip netip.Addr) *frozenSet {
	if d.opt.MAC == nil {
		return nil
	}
	mac, ok := d.opt.MAC(ip.Unmap().WithZone(""))
	if !ok {
		return nil
	}
	d.frozen.mu.RLock()
	defer d.frozen.mu.RUnlock()
	return d.frozen.byMAC[mac]
}

// Freeze limits a device to the domains in its profile, until Unfreeze. One that is frozen already stays as it is.
func (d *Devices) Freeze(ctx context.Context, id int64) error {
	// Before mu is taken, which every Resolve waits for.
	if d.opt.Flush != nil {
		if err := d.opt.Flush(ctx); err != nil {
			return fmt.Errorf("freeze device: %w", err)
		}
	}
	return d.changeFrozen(ctx, id, "freeze device", func(tx *sql.Tx) error {
		var isFrozen, watched bool
		if err := tx.QueryRowContext(ctx, `SELECT frozen_at IS NOT NULL, learned_at IS NOT NULL FROM device
			WHERE id = ?`, id).Scan(&isFrozen, &watched); err != nil || isFrozen {
			return err
		}
		if !watched {
			return ErrLearning
		}
		visible, err := d.visible(ctx, tx, id)
		if err != nil {
			return err
		}
		if !visible[id] {
			return ErrNoMAC
		}
		domains, err := profileDomains(ctx, tx, id)
		if err != nil {
			return err
		}
		return storeFrozen(ctx, tx, id, &domains)
	})
}

// profileDomains returns the domains in a device's profile that can be frozen. The rest are names with escaped
// characters, which the owner could neither enter nor restore.
func profileDomains(ctx context.Context, tx *sql.Tx, id int64) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT domain FROM device_domain WHERE device_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return nil, err
		}
		if domain, ok := freezable(domain); ok {
			out = append(out, domain)
		}
	}
	return out, rows.Err()
}

// freezable returns the registrable domain of name, normalized, unless name is none a frozen device can be held to.
func freezable(name string) (domain string, ok bool) {
	name = filter.Normalize(name)
	domain, ok = behaviour.Registrable(name)
	return domain, ok && filter.ValidName(name)
}

// Unfreeze lets a device ask for everything again and forgets its frozen domains.
func (d *Devices) Unfreeze(ctx context.Context, id int64) error {
	return d.changeFrozen(ctx, id, "unfreeze device", func(tx *sql.Tx) error {
		return storeFrozen(ctx, tx, id, nil)
	})
}

// AllowFrozen lets a frozen device ask for the registrable domain of name, too.
func (d *Devices) AllowFrozen(ctx context.Context, id int64, name string) error {
	domain, ok := freezable(name)
	if !ok {
		return fmt.Errorf("%w: %.80q is no domain", ErrInvalid, name)
	}
	return d.changeFrozen(ctx, id, "allow a frozen device a domain", func(tx *sql.Tx) error {
		var isFrozen bool
		if err := tx.QueryRowContext(ctx, `SELECT frozen_at IS NOT NULL FROM device WHERE id = ?`, id).
			Scan(&isFrozen); err != nil {
			return err
		}
		if !isFrozen {
			return ErrNotFrozen
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO frozen_domain (device_id, domain, source, added_at)
			VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, id, domain, store.FrozenOwner, time.Now().UnixMilli())
		return err
	})
}

// RemoveFrozen takes one of its domains from a frozen device.
func (d *Devices) RemoveFrozen(ctx context.Context, id int64, domain string) error {
	return d.changeFrozen(ctx, id, "remove a frozen device's domain", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM frozen_domain WHERE device_id = ? AND domain = ?`,
			id, filter.Normalize(domain))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// changeFrozen runs change in a transaction and brings the memory in step with what it left of a device.
func (d *Devices) changeFrozen(ctx context.Context, id int64, what string, change func(*sql.Tx) error) error {
	d.mu.Lock() // the order of the writes is that of the changes in memory
	defer d.mu.Unlock()
	k, err := d.storeChange(ctx, id, change)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrLearning), errors.Is(err, ErrNoMAC), errors.Is(err, ErrNotFrozen):
		return err
	case err != nil:
		return fmt.Errorf("%s: %w", what, err)
	}
	d.frozen.set(id, k.frozen, k.banned, k.macs)
	return nil
}

func (d *Devices) storeChange(ctx context.Context, id int64, change func(*sql.Tx) error) (known, error) {
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return known{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := change(tx); err != nil {
		return known{}, err
	}
	k, err := d.known(ctx, tx, id)
	if err != nil {
		return known{}, err
	}
	return k, tx.Commit()
}

// storeFrozen makes domains all a device may ask for, as if they were its profile now; nil: it is not frozen.
func storeFrozen(ctx context.Context, tx *sql.Tx, id int64, domains *[]string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM frozen_domain WHERE device_id = ?`, id); err != nil {
		return err
	}
	now := sql.NullInt64{Int64: time.Now().UnixMilli(), Valid: domains != nil}
	if _, err := tx.ExecContext(ctx, `UPDATE device SET frozen_at = ? WHERE id = ?`, now, id); err != nil || domains == nil {
		return err
	}
	for _, domain := range *domains {
		if _, err := tx.ExecContext(ctx, `INSERT INTO frozen_domain (device_id, domain, source, added_at)
			VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, id, domain, store.FrozenSnapshot, now); err != nil {
			return err
		}
	}
	return nil
}

// FrozenDomains returns what a frozen device may ask for, sorted; none for one that is not frozen.
func (d *Devices) FrozenDomains(ctx context.Context, id int64) ([]FrozenDomain, error) {
	var exists bool
	if err := d.opt.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device WHERE id = ?)`, id).
		Scan(&exists); err != nil {
		return nil, fmt.Errorf("read frozen domains: %w", err)
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT domain, source, added_at FROM frozen_domain WHERE device_id = ?
		ORDER BY domain`, id)
	if err != nil {
		return nil, fmt.Errorf("read frozen domains: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []FrozenDomain
	for rows.Next() {
		var (
			f     FrozenDomain
			added int64
		)
		if err := rows.Scan(&f.Domain, &f.Source, &added); err != nil {
			return nil, fmt.Errorf("read frozen domains: %w", err)
		}
		f.AddedAt = time.UnixMilli(added)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read frozen domains: %w", err)
	}
	return out, nil
}

// Visible returns the devices whose MAC is visible here now: only those can be frozen or banned, and only for them
// it counts.
func (d *Devices) Visible(ctx context.Context) (map[int64]bool, error) {
	visible, err := d.visible(ctx, d.opt.DB, 0)
	if err != nil {
		return nil, fmt.Errorf("look for the devices' MACs: %w", err)
	}
	return visible, nil
}

// visible is Visible for one device, 0 for all. The neighbour table has to give one of a device's own MACs for one of
// its addresses: the MAC stored with it may be from another installation.
func (d *Devices) visible(ctx context.Context, db interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, id int64) (map[int64]bool, error) {
	visible := map[int64]bool{}
	if d.opt.MAC == nil {
		return visible, nil
	}
	owner := map[string]int64{}
	read := func(query string, use func(key string, device int64)) error {
		rows, err := db.QueryContext(ctx, query, id)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var (
				key    string
				device int64
			)
			if err := rows.Scan(&key, &device); err != nil {
				return err
			}
			use(key, device)
		}
		return rows.Err()
	}
	if err := read(`SELECT mac, device_id FROM device_mac WHERE ?1 IN (0, device_id)`,
		func(mac string, device int64) { owner[mac] = device }); err != nil {
		return nil, err
	}
	err := read(`SELECT ip, device_id FROM device_addr WHERE ?1 IN (0, device_id)`, func(ip string, device int64) {
		for _, addr := range d.parse(device, ip) {
			if mac, ok := d.opt.MAC(addr); ok && owner[mac] == device {
				visible[device] = true
			}
		}
	})
	return visible, err
}

// frozenDomains returns what a device may ask for, nil when it is not frozen.
func frozenDomains(ctx context.Context, tx *sql.Tx, id int64) (map[string]struct{}, error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.domain FROM device d LEFT JOIN frozen_domain f ON f.device_id = d.id
		WHERE d.id = ? AND d.frozen_at IS NOT NULL`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out map[string]struct{}
	for rows.Next() {
		var domain sql.NullString // NULL: frozen without any
		if err := rows.Scan(&domain); err != nil {
			return nil, err
		}
		if out == nil {
			out = map[string]struct{}{}
		}
		if domain.Valid {
			out[domain.String] = struct{}{}
		}
	}
	return out, rows.Err()
}

// loadFrozen reads the frozen and the banned devices from the database. Called with mu held.
func (d *Devices) loadFrozen(ctx context.Context) error {
	tx, err := d.opt.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id FROM device WHERE frozen_at IS NOT NULL OR banned_at IS NOT NULL`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	fresh := newFrozen()
	for _, id := range ids {
		k, err := d.known(ctx, tx, id)
		if err != nil {
			return err
		}
		fresh.set(id, k.frozen, k.banned, k.macs)
	}
	d.frozen.replace(fresh)
	return nil
}

// replace takes over what fresh holds, which nobody else uses.
func (f *frozen) replace(fresh *frozen) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.byMAC, f.byDevice = fresh.byMAC, fresh.byDevice
}

package device

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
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
	// nameRoundMax bounds a round: a sleeping device costs a timeout, and a new one waits for the round to end.
	nameRoundMax = 20

	maxNameRunes = 80 // of the owner's own, and of one a device announces
)

// ErrInvalid wraps what is wrong with a new name. The text is safe to show.
var ErrInvalid = errors.New("invalid input")

// naming is the state of the lookups between their rounds.
type naming struct {
	wake chan struct{} // holds one: a round asks every device that is due
	// asked is when a device still due was last asked, by its id. Without it the ones that never answer, and so are never
	// checked, would fill every round. Used by nameDue alone, which runs once at a time.
	asked map[int64]time.Time
}

func newNaming() naming { return naming{wake: make(chan struct{}, 1), asked: map[int64]time.Time{}} }

// wakeUp starts the next round now. It never blocks.
func (n *naming) wakeUp() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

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

// Run names devices until ctx ends, and recognises the known ones by it.
func (d *Devices) Run(ctx context.Context) {
	if d.opt.PTR == nil && d.opt.Announced == nil {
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
		case <-d.naming.wake:
		}
	}
}

// nameDue asks for the names of the devices not checked within nameAge, nameRoundMax of them at most.
func (d *Devices) nameDue(ctx context.Context, now time.Time) error {
	// Read to the end first: a lookup may take seconds, and the read would stay open all along.
	due, err := d.due(ctx, now)
	if err != nil {
		return err
	}
	var errs []error
	gone := map[int64]bool{} // merged away in this round
	for _, u := range due {
		if gone[u.id] {
			continue
		}
		d.naming.asked[u.id] = now
		found, ok := d.lookUp(ctx, u.id, u.ips)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !ok {
			continue
		}
		ids, err := d.storeNames(ctx, u, found, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("store the names of device %d: %w", u.id, err))
		}
		for _, id := range ids {
			gone[id] = true
			delete(d.naming.asked, id) // the id may be given again
		}
	}
	return errors.Join(errs...)
}

// unchecked is a device to ask about.
type unchecked struct {
	id      int64
	checked int64    // when it last had an outcome or was asked, 0 for never
	ips     []string // the most recent first, never empty
}

// due returns the devices to ask about in this round, in order. One whose addresses all moved on is left out.
func (d *Devices) due(ctx context.Context, now time.Time) ([]unchecked, error) {
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT id, checked, ip FROM (
			SELECT d.id, coalesce(d.name_checked_at, 0) AS checked, a.ip,
				row_number() OVER (PARTITION BY d.id ORDER BY a.last_seen DESC, a.ip) AS n
			FROM device d JOIN device_addr a ON a.device_id = d.id
			WHERE (d.name_checked_at IS NULL OR d.name_checked_at < ?) AND a.last_seen >= ?)
		WHERE n <= ? ORDER BY id, n`, now.Add(-nameAge).UnixMilli(), now.Add(-nameAddrAge).UnixMilli(), nameAddrsMax)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []unchecked
	for rows.Next() {
		var (
			u  unchecked
			ip string
		)
		if err := rows.Scan(&u.id, &u.checked, &ip); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].id != u.id {
			out = append(out, u)
		}
		last := &out[len(out)-1]
		last.ips = append(last.ips, ip)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	asked := make(map[int64]time.Time, len(out)) // what is no longer due is forgotten
	for i, u := range out {
		if at, ok := d.naming.asked[u.id]; ok {
			asked[u.id] = at
			out[i].checked = max(u.checked, at.UnixMilli())
		}
	}
	d.naming.asked = asked
	slices.SortStableFunc(out, func(a, b unchecked) int { return cmp.Compare(a.checked, b.checked) })
	return out[:min(len(out), nameRoundMax)], nil
}

// reported is a name found for a device.
type reported struct {
	ip   string // the address it was found by
	name string
	key  string // "" for none
}

// lookUp asks about one device: the reverse lookup of its addresses until one has a name, and the device itself at the
// most recent one. The names come in the order they are worth showing. ok is false without an outcome worth a day: no
// name, but not everyone asked gave an answer, the next round may.
func (d *Devices) lookUp(ctx context.Context, id int64, ips []string) (found []reported, ok bool) {
	ok = true
	if d.opt.PTR != nil {
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, false
			}
			name, err := ask(ctx, d.opt.PTR, ip)
			if err != nil {
				d.opt.Log.Debug("no answer about a device's name", "device", id, "err", err)
				ok = false
				continue
			}
			if name = strings.TrimSuffix(name, "."); name != "" {
				found = append(found, reported{ip: ip, name: name, key: claimKey(name)})
				break
			}
		}
	}
	if d.opt.Announced != nil && ctx.Err() == nil {
		name, err := ask(ctx, d.opt.Announced, ips[0])
		if err != nil {
			d.opt.Log.Debug("a device did not tell its name", "device", id, "err", err)
			ok = false
		} else if name = printable(name); name != "" {
			found = append(found, reported{ip: ips[0], name: name, key: announcedKey(name)})
		}
	}
	return found, ok || len(found) > 0
}

// ask returns the name source has for ip, "" for none.
func ask(ctx context.Context, source func(context.Context, netip.Addr) (string, bool, error), ip string) (string, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, nameTimeout)
	defer cancel()
	name, ok, err := source(ctx, addr)
	if err != nil || !ok {
		return "", err
	}
	return name, nil
}

// printable is a name as the device wrote it, fit to be shown.
func printable(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name))
	if r := []rune(name); len(r) > maxNameRunes {
		name = strings.TrimSpace(string(r[:maxNameRunes]))
	}
	return name
}

// storeNames writes what was found for a device and matches it by the keys it did not have before. It returns the
// devices merged away. All in one transaction: a key stored without its match would never be matched again.
func (d *Devices) storeNames(ctx context.Context, u unchecked, found []reported, now time.Time) (gone []int64, err error) {
	d.mu.Lock() // a Resolve in between would keep a merged device in the cache
	defer d.mu.Unlock()
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Only what was found by an address that is still the device's: it may have moved, or the id been reused, during the
	// lookup. Then the device is asked again in the next round.
	owns := func(ip string) (owned bool, err error) {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_addr WHERE ip = ? AND device_id = ?)`,
			ip, u.id).Scan(&owned)
		return owned, err
	}
	checked, err := owns(u.ips[0])
	if err != nil {
		return nil, err
	}
	var (
		name  string
		fresh []string
	)
	for _, r := range found {
		owned, err := owns(r.ip)
		if err != nil {
			return nil, err
		}
		if !owned {
			checked = false
			continue
		}
		if name == "" {
			name = r.name
		}
		if r.key == "" {
			continue
		}
		added, err := claim(ctx, tx, u.id, r.key, now)
		if err != nil {
			return nil, err
		}
		if added {
			fresh = append(fresh, r.key)
		}
	}
	// The owner may have named the device during the lookup, too.
	if _, err := tx.ExecContext(ctx, `UPDATE device SET name = iif(name_owner = 0 AND ?1 <> '', ?1, name),
		name_checked_at = iif(?2, ?3, name_checked_at) WHERE id = ?4`, name, checked, now.UnixMilli(), u.id); err != nil {
		return nil, err
	}

	var merges []merged
	for _, key := range fresh {
		m, ok, err := d.match(ctx, tx, u.id, key, now)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		merges = append(merges, m)
		if m.from == u.id {
			break
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	for _, m := range merges {
		d.afterMerge(m.from, m.to, m.known)
		gone = append(gone, m.from)
	}
	return gone, nil
}

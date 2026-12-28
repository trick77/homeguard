package device

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// nameEvery is the time between two rounds, and before a device without a name is asked for the second time.
	nameEvery = 2 * time.Minute
	// nameAge is how long a name holds, and the longest a device without one waits for the next lookup.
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

	mu sync.Mutex // held for the map alone, never over a lookup or a write
	// tries are the lookups of a device by its id: without them the ones that never tell a name would fill every round.
	// Counted before the lookup, so that one under way brings nothing back for a device deleted meanwhile.
	tries map[int64]tries
}

// tries is how often a device was asked, and when last.
type tries struct {
	n  int
	at time.Time
}

func newNaming() naming { return naming{wake: make(chan struct{}, 1), tries: map[int64]tries{}} }

func (n *naming) count(id int64, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tries[id] = tries{n: n.tries[id].n + 1, at: now}
}

// drop makes a device one that was never asked.
func (n *naming) drop(id int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.tries, id)
}

func (n *naming) reset() {
	n.mu.Lock()
	defer n.mu.Unlock()
	clear(n.tries)
}

// due returns those of us whose turn it is, the longest unasked first. us are all that may be asked: the tries of any
// other device are forgotten.
func (n *naming) due(us []unchecked, now time.Time) []unchecked {
	n.mu.Lock()
	defer n.mu.Unlock()
	kept := make(map[int64]tries, len(us))
	var out []unchecked
	for _, u := range us {
		if t, ok := n.tries[u.id]; ok {
			kept[u.id] = t
			if !t.over(u.keyed, now) {
				continue
			}
			u.checked = max(u.checked, t.at.UnixMilli())
		}
		out = append(out, u)
	}
	n.tries = kept
	slices.SortStableFunc(out, func(a, b unchecked) int { return cmp.Compare(a.checked, b.checked) })
	return out
}

// over reports whether the wait after the last try is. A device without a key waits longer each time: it may have been
// asked too early, or it never tells a name.
func (t tries) over(keyed bool, now time.Time) bool {
	if keyed {
		return now.Sub(t.at) > nameAge
	}
	wait := nameEvery
	for i := 1; i < t.n && wait < nameAge; i++ {
		wait *= 2
	}
	return now.Sub(t.at) >= min(wait, nameAge)
}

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
	if name == "" {
		d.naming.drop(id)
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

// nameDue asks for the names of the devices whose turn it is, nameRoundMax of them at most: once per nameAge where it
// has a key, at growing intervals where it has none. Then it decides about the new ones that had to wait.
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
		d.naming.count(u.id, now)
		found, complete := d.lookUp(ctx, u.id, u.ips)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !complete && len(found) == 0 {
			continue
		}
		ids, err := d.storeNames(ctx, u, found, complete, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("store the names of device %d: %w", u.id, err))
		}
		for _, id := range ids {
			gone[id] = true
		}
	}

	waiting, err := d.undecided(ctx, now)
	if err != nil {
		errs = append(errs, fmt.Errorf("read the undecided devices: %w", err))
	}
	for _, u := range waiting {
		if gone[u.id] {
			continue
		}
		ids, err := d.decide(ctx, u, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("match device %d: %w", u.id, err))
		}
		for _, id := range ids {
			gone[id] = true
		}
	}
	return errors.Join(errs...)
}

// due returns the devices to ask about in this round, in order. One whose addresses all moved on is left out.
func (d *Devices) due(ctx context.Context, now time.Time) ([]unchecked, error) {
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT id, keyed, checked, ip FROM (
			SELECT d.id, d.keyed, coalesce(d.name_checked_at, 0) AS checked, a.ip,
				row_number() OVER (PARTITION BY d.id ORDER BY a.last_seen DESC, a.ip) AS n
			FROM (SELECT id, name_checked_at, EXISTS (SELECT 1 FROM device_claim c
				WHERE c.device_id = device.id AND c.seen_at >= ?) AS keyed FROM device) d
			JOIN device_addr a ON a.device_id = d.id
			WHERE (NOT d.keyed OR d.name_checked_at IS NULL OR d.name_checked_at < ?) AND a.last_seen >= ?)
		WHERE n <= ? ORDER BY id, n`, now.Add(-claimAge).UnixMilli(), now.Add(-nameAge).UnixMilli(),
		now.Add(-nameAddrAge).UnixMilli(), nameAddrsMax)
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
		if err := rows.Scan(&u.id, &u.keyed, &u.checked, &ip); err != nil {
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
	out = d.naming.due(out, now)
	return out[:min(len(out), nameRoundMax)], nil
}

// reported is a name found for a device.
type reported struct {
	ip   string // the address it was found by
	name string
	key  string // "" for none
}

// lookUp asks about one device: the reverse lookup of its addresses until one has a name, and the device itself at the
// most recent one it can be asked at. The names come in the order they are worth showing. complete is false when not
// everyone asked gave an answer: there may be more names.
func (d *Devices) lookUp(ctx context.Context, id int64, ips []string) (found []reported, complete bool) {
	complete = true
	if d.opt.PTR != nil {
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, false
			}
			name, err := ask(ctx, d.opt.PTR, ip)
			if err != nil {
				d.opt.Log.Debug("no answer about a device's name", "device", id, "err", err)
				complete = false
				continue
			}
			if name = strings.TrimSuffix(name, "."); name != "" {
				found = append(found, reported{ip: ip, name: name, key: reverseKey(name, ip)})
				break
			}
		}
	}
	if i := slices.IndexFunc(ips, askable); i >= 0 && d.opt.Announced != nil && ctx.Err() == nil {
		name, err := ask(ctx, d.opt.Announced, ips[i])
		if err != nil {
			d.opt.Log.Debug("a device did not tell its name", "device", id, "err", err)
			complete = false
		} else if name = printable(name); name != "" {
			found = append(found, reported{ip: ips[i], name: name, key: announcedKey(name)})
		}
	}
	return found, complete
}

// askable reports whether a device can be asked for its name at ip. Not at a link-local address, often its most recent
// one: that needs a zone, which is not known. The source would answer "no name" there without asking anyone.
func askable(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && !addr.IsUnspecified() && !addr.IsLoopback() && !addr.IsMulticast() && !addr.IsLinkLocalUnicast()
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

// storeNames writes what was found for a device and matches it by the keys it did not have before. After a complete
// lookup the keys it no longer reports go. It returns the devices merged away. All in one transaction: a key stored
// without its match might never be matched again.
func (d *Devices) storeNames(
	ctx context.Context, u unchecked, found []reported, complete bool, now time.Time,
) (gone []int64, err error) {
	d.mu.Lock() // a Resolve in between would keep a merged device in the cache
	defer d.mu.Unlock()
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Only what was found by an address that is still the device's: it may have moved, or the id been reused, during the
	// lookup. Then the lookup had no outcome.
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
		name        string
		keys, fresh []string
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
		keys = append(keys, r.key)
		isFresh, err := claim(ctx, tx, u.id, r.key, now)
		if err != nil {
			return nil, err
		}
		if isFresh {
			fresh = append(fresh, r.key)
		}
	}
	if complete && checked && len(keys) > 0 {
		if err := unclaim(ctx, tx, u.id, keys); err != nil {
			return nil, err
		}
	}
	// The owner may have named the device during the lookup, too.
	if _, err := tx.ExecContext(ctx, `UPDATE device SET name = iif(name_owner = 0 AND ?1 <> '', ?1, name),
		name_checked_at = iif(?2, ?3, name_checked_at) WHERE id = ?4`, name, checked, now.UnixMilli(), u.id); err != nil {
		return nil, err
	}

	merges, err := d.matchAll(ctx, tx, u.id, fresh, now)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.afterMerges(merges), nil
}

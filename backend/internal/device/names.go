package device

import (
	"cmp"
	"context"
	"database/sql"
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
	// nameAge is how long settled names hold, and the longest any other device waits for the next lookup.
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
	// tries are the lookups of a device by its id since its names were last settled: without them the ones that never
	// tell a name would fill every round. Counted before the lookup, so that one under way brings nothing back for a
	// device deleted meanwhile.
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
			if !t.over(now) {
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

// over reports whether the wait after the last try is. It gets longer each time: the device may have been asked too early
// or asleep, or it never tells a name.
func (t tries) over(now time.Time) bool {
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

// Rename gives a device the owner's own name, which no lookup overwrites. "" takes it back: the device has the name that
// was looked up again, if there is one, and is asked in the next round.
func (d *Devices) Rename(ctx context.Context, id int64, name string) error {
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > maxNameRunes {
		return fmt.Errorf("%w: the name is longer than %d characters", ErrInvalid, maxNameRunes)
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("%w: the name has a control character", ErrInvalid)
	}
	res, err := d.opt.DB.ExecContext(ctx, `UPDATE device SET
		name = iif(?1 <> '', ?1, iif(name_owner = 1, auto_name, name)),
		auto_name = iif(?1 = '', '', iif(name_owner = 1, auto_name, name)),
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

// nameDue asks for the names of the devices whose turn it is, nameRoundMax of them at most: once per nameAge where they
// are settled, at growing intervals where not. Then it decides about the new ones that had to wait.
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
		answers, complete := d.lookUp(ctx, u.id, u.ips)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(answers) == 0 {
			continue
		}
		ids, err := d.storeNames(ctx, u.id, answers, complete, now)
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
	out = d.naming.due(out, now)
	return out[:min(len(out), nameRoundMax)], nil
}

// answer is what one source said about a device.
type answer struct {
	source string
	ips    []string // what it holds for: the address with the name, or all those asked about when there is none
	name   string   // "" for none
	key    string   // "" for none
}

// lookUp asks about one device: the reverse lookup of its addresses until one has a name, and the device itself at the
// most recent one it can be asked at. The answers come in the order their names are worth showing. complete is false
// when not everyone asked gave one: there may be more names.
func (d *Devices) lookUp(ctx context.Context, id int64, ips []string) (answers []answer, complete bool) {
	complete = true
	if d.opt.PTR != nil {
		a, answered := answer{source: sourcePTR, ips: ips}, true
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, false
			}
			name, err := ask(ctx, d.opt.PTR, ip)
			if err != nil {
				d.opt.Log.Debug("no answer about a device's name", "device", id, "err", err)
				answered = false
				continue
			}
			if name = strings.TrimSuffix(name, "."); name != "" {
				a.ips, a.name, a.key, answered = []string{ip}, name, reverseKey(name, ip), true
				break
			}
		}
		if answered {
			answers = append(answers, a)
		} else {
			complete = false
		}
	}
	if i := slices.IndexFunc(ips, askable); i >= 0 && d.opt.Announced != nil && ctx.Err() == nil {
		name, err := ask(ctx, d.opt.Announced, ips[i])
		if err != nil {
			d.opt.Log.Debug("a device did not tell its name", "device", id, "err", err)
			complete = false
		} else {
			name = printable(name)
			answers = append(answers, answer{
				source: sourceAnnounced, ips: ips[i : i+1], name: name, key: announcedKey(name),
			})
		}
	}
	return answers, complete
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

// storeNames writes what the sources said about a device and matches it by the keys it did not have before. What a
// source no longer tells goes. The names are settled, for nameAge, once everyone asked gave an answer and the device can
// be recognised by one. It returns the devices merged away. All in one transaction: a key stored without its match
// might never be matched again.
func (d *Devices) storeNames(
	ctx context.Context, id int64, answers []answer, complete bool, now time.Time,
) (gone []int64, err error) {
	d.mu.Lock() // a Resolve in between would keep a merged device in the cache
	defer d.mu.Unlock()
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		name  string
		keyed bool // by a name that is not a factory's
		valid []answer
		fresh []string
	)
	for _, a := range answers {
		// Only what holds for addresses that are still the device's: they may have moved, or the id been reused, during
		// the lookup. Then it is no answer.
		owned, err := owns(ctx, tx, id, a.ips)
		if err != nil {
			return nil, err
		}
		if !owned {
			complete = false
			continue
		}
		valid = append(valid, a)
		if name == "" {
			name = a.name
		}
		if a.key == "" {
			continue
		}
		keyed = keyed || !factoryName(a.key)
		isFresh, err := claim(ctx, tx, id, a.source, a.key, now)
		if err != nil {
			return nil, err
		}
		if isFresh {
			fresh = append(fresh, a.key)
		}
	}
	// Only now: a key that moved from one source to the other is not fresh.
	for _, a := range valid {
		if err := unclaim(ctx, tx, id, a.source, a.key); err != nil {
			return nil, err
		}
	}
	settled := complete && keyed
	// The owner may have named the device during the lookup, too.
	if _, err := tx.ExecContext(ctx, `UPDATE device SET name = iif(name_owner = 0 AND ?1 <> '', ?1, name),
		auto_name = iif(name_owner = 1 AND ?1 <> '', ?1, auto_name),
		name_checked_at = iif(?2, ?3, name_checked_at) WHERE id = ?4`, name, settled, now.UnixMilli(), id); err != nil {
		return nil, err
	}

	merges, err := d.matchAll(ctx, tx, id, fresh, now)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if settled {
		d.naming.drop(id) // the next try that fails is the first one again
	}
	return d.afterMerges(merges), nil
}

// owns reports whether all of ips are a device's.
func owns(ctx context.Context, tx *sql.Tx, id int64, ips []string) (bool, error) {
	for _, ip := range ips {
		var owned bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_addr WHERE ip = ? AND device_id = ?)`,
			ip, id).Scan(&owned); err != nil || !owned {
			return false, err
		}
	}
	return true, nil
}

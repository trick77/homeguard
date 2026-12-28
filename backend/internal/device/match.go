package device

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/oui"
)

const (
	// newFor is how long a device counts as new: only then may it turn out by itself to be one already known.
	newFor = 24 * time.Hour
	// quietFor is how long the known device must not have asked since the new one appeared. The new one is looked up
	// seconds after its first query: until then a known one that is right there looks gone, too.
	quietFor = 10 * time.Minute
	// claimAge is how long a reported name counts: a phone handed down must not take in its former owner's next one.
	claimAge = 30 * 24 * time.Hour
)

// factoryNames begin the keys of names nobody chose: the second "iPhone" in the house is often a guest's.
var factoryNames = []string{
	"iphone", "ipad", "macbook", "imac", "macmini", "macstudio", "applewatch", "appletv", "homepod",
	"android", "galaxy", "pixel", "oneplus", "xiaomi", "redmi", "huawei",
	"desktop", "laptop", "localhost", "unknown",
}

func factoryName(key string) bool {
	return slices.ContainsFunc(factoryNames, func(name string) bool { return strings.HasPrefix(key, name) })
}

// claimKey is what makes two spellings of a reported name one: its first label's letters and digits, in lower case. A
// router turns "Maxs iPhone" into "maxs-iphone.lan". "" when nothing is left.
func claimKey(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, firstLabel(name))
}

// announcedKey is claimKey for the name a device announces, a single label whose dots are its own: cut at the first
// one, "Dr. Max" and "Dr. Anna" would be the same.
func announcedKey(name string) string {
	const domain = ".local"
	if i := len(name) - len(domain); i >= 0 && strings.EqualFold(name[i:], domain) {
		name = name[:i]
	}
	return claimKey(strings.NewReplacer(`\`, `\\`, `.`, `\.`).Replace(name))
}

// firstLabel is the first label of a name in presentation format, without its escapes: \DDD is a byte, a backslash
// before anything else is dropped.
func firstLabel(name string) string {
	b := make([]byte, 0, len(name))
	for i := 0; i < len(name) && name[i] != '.'; i++ {
		if name[i] != '\\' {
			b = append(b, name[i])
			continue
		}
		if i+3 < len(name) {
			if n, err := strconv.ParseUint(name[i+1:i+4], 10, 8); err == nil {
				b = append(b, byte(n))
				i += 3
				continue
			}
		}
		if i++; i < len(name) {
			b = append(b, name[i])
		}
	}
	return string(b)
}

// reverseKey is claimKey for the name the reverse lookup has for ip. "" for one the router made from the address: it
// goes with the lease, and whoever gets that next would be the same device.
func reverseKey(name, ip string) string {
	key := claimKey(name)
	addr, err := netip.ParseAddr(ip)
	if err != nil || !strings.ContainsFunc(key, func(r rune) bool { return !unicode.IsDigit(r) }) ||
		slices.ContainsFunc(spelled(addr), func(s string) bool { return strings.Contains(key, s) }) {
		return ""
	}
	return key
}

// spelled returns how an address reads in a key, which has no separators.
func spelled(ip netip.Addr) []string {
	if ip = ip.Unmap(); ip.Is4() {
		b := ip.As4()
		return []string{
			fmt.Sprintf("%d%d%d%d", b[0], b[1], b[2], b[3]),
			fmt.Sprintf("%03d%03d%03d%03d", b[0], b[1], b[2], b[3]),
		}
	}
	b := ip.As16()
	return []string{hex.EncodeToString(b[:]), hex.EncodeToString(b[8:])}
}

// claim notes that a device reported a name with this key. fresh is false when it had before, and that still counts.
func claim(ctx context.Context, tx *sql.Tx, id int64, key string, now time.Time) (fresh bool, err error) {
	if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM device_claim
		WHERE device_id = ? AND claim = ? AND seen_at >= ?)`, id, key, now.Add(-claimAge).UnixMilli()).
		Scan(&fresh); err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO device_claim (device_id, claim, seen_at) VALUES (?, ?, ?)
		ON CONFLICT DO UPDATE SET seen_at = max(seen_at, excluded.seen_at)`, id, key, now.UnixMilli())
	return fresh, err
}

// unclaim deletes the keys of a device that are not among keys, those it still reports.
func unclaim(ctx context.Context, tx *sql.Tx, id int64, keys []string) error {
	list, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM device_claim WHERE device_id = ?
		AND claim NOT IN (SELECT value FROM json_each(?))`, id, string(list))
	return err
}

// merged is a merge done in a transaction, for afterMerge.
type merged struct {
	from, to int64
	known    known
}

// undecided returns the new devices that reported a name an older one did before, and that nothing was decided about
// although the time to wait for the older one is over.
func (d *Devices) undecided(ctx context.Context, now time.Time) ([]undecided, error) {
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT d.id, c.claim FROM device d JOIN device_claim c ON c.device_id = d.id
		WHERE d.first_seen > ?1 AND d.first_seen <= ?2 AND d.same_as IS NULL AND d.same_as_off = 0 AND c.seen_at >= ?3
			AND EXISTS (SELECT 1 FROM device_claim oc JOIN device o ON o.id = oc.device_id
				WHERE oc.claim = c.claim AND oc.seen_at >= ?3 AND (o.first_seen, o.id) < (d.first_seen, d.id))
		ORDER BY d.id, c.claim`,
		now.Add(-newFor).UnixMilli(), now.Add(-quietFor).UnixMilli(), now.Add(-claimAge).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []undecided
	for rows.Next() {
		var (
			u   undecided
			key string
		)
		if err := rows.Scan(&u.id, &key); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].id != u.id {
			out = append(out, u)
		}
		last := &out[len(out)-1]
		last.keys = append(last.keys, key)
	}
	return out, rows.Err()
}

// decide matches a device again by the keys it has. It returns the devices merged away.
func (d *Devices) decide(ctx context.Context, u undecided, now time.Time) (gone []int64, err error) {
	d.mu.Lock() // as storeNames
	defer d.mu.Unlock()
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	merges, err := d.matchAll(ctx, tx, u.id, u.keys, now)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d.afterMerges(merges), nil
}

// matchAll matches device id by each of keys, until it is merged away itself.
func (d *Devices) matchAll(
	ctx context.Context, tx *sql.Tx, id int64, keys []string, now time.Time,
) (merges []merged, err error) {
	for _, key := range keys {
		m, ok, err := d.match(ctx, tx, id, key, now)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		merges = append(merges, m)
		if m.from == id {
			break
		}
	}
	return merges, nil
}

// afterMerges is afterMerge for each of merges. It returns the devices merged away.
func (d *Devices) afterMerges(merges []merged) (gone []int64) {
	for _, m := range merges {
		d.afterMerge(m.from, m.to, m.known)
		gone = append(gone, m.from)
	}
	return gone
}

// match looks for the one other device that reported the same name as device id. Of the two the one seen first keeps
// its id: the later one is merged into it (ok), or, where that would give either something or the two may well be
// different devices, only noted as possibly the same. Neither before the later one is there for quietFor: a later round
// decides. A name is the device's own claim, anyone can take one: so nothing is ever to be gained by it.
func (d *Devices) match(ctx context.Context, tx *sql.Tx, id int64, key string, now time.Time) (m merged, ok bool, err error) {
	pair, err := claimants(ctx, tx, key, now)
	if err != nil || len(pair) != 2 || (pair[0].id != id && pair[1].id != id) {
		return merged{}, false, err
	}
	older, newer := pair[0], pair[1]
	if newer.sameAsOff || now.UnixMilli()-newer.firstSeen < quietFor.Milliseconds() {
		return merged{}, false, nil
	}
	if factoryName(key) || !newer.isNew(now) || !newer.gainless || !older.gainless || older.lastSeen >= newer.firstSeen ||
		!older.randomMACs || !newer.randomMACs {
		_, err := tx.ExecContext(ctx, `UPDATE device SET same_as = ? WHERE id = ?`, older.id, newer.id)
		return merged{}, false, err
	}
	if err := merge(ctx, tx, newer.id, older.id, JoinedName); err != nil {
		return merged{}, false, err
	}
	k, err := d.known(ctx, tx, older.id)
	if err != nil {
		return merged{}, false, err
	}
	return merged{from: newer.id, to: older.id, known: k}, true, nil
}

// NotSame takes back the suggestion that a device is one already known, for good: the owner said they are different.
func (d *Devices) NotSame(ctx context.Context, id int64) error {
	d.mu.Lock() // a match under way would write its suggestion, or merge the two, after the owner's word
	defer d.mu.Unlock()
	res, err := d.opt.DB.ExecContext(ctx, `UPDATE device SET same_as = NULL, same_as_off = 1 WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("decline a suggestion: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("decline a suggestion: %w", err)
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (c claimant) isNew(now time.Time) bool {
	return c.untouched && now.UnixMilli()-c.firstSeen < newFor.Milliseconds()
}

// claimants returns the devices that reported a key within claimAge, the one seen first at the front. Three stand for
// any more.
func claimants(ctx context.Context, tx *sql.Tx, key string, now time.Time) ([]claimant, error) {
	rows, err := tx.QueryContext(ctx, `SELECT d.id, d.first_seen, d.last_seen, coalesce(d.policy_id, ?1) = ?1 AND d.name_owner = 0,
			coalesce(d.policy_id, ?1) = ?1 AND coalesce(d.muted_until, 0) <= ?2
				AND NOT EXISTS (SELECT 1 FROM normal n WHERE n.device_id = d.id AND n.source = 'owner'),
			coalesce((SELECT group_concat(m.mac, ' ') FROM device_mac m WHERE m.device_id = d.id), ''), d.same_as_off
		FROM device_claim c JOIN device d ON d.id = c.device_id
		WHERE c.claim = ?3 AND c.seen_at >= ?4 ORDER BY d.first_seen, d.id LIMIT 3`,
		filter.DefaultPolicy, now.UnixMilli(), key, now.Add(-claimAge).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []claimant
	for rows.Next() {
		var (
			c    claimant
			macs string
		)
		if err := rows.Scan(&c.id, &c.firstSeen, &c.lastSeen, &c.untouched, &c.gainless, &macs, &c.sameAsOff); err != nil {
			return nil, err
		}
		c.randomMACs = !slices.ContainsFunc(strings.Fields(macs), func(mac string) bool { return !oui.Random(mac) })
		out = append(out, c)
	}
	return out, rows.Err()
}

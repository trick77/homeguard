package device

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/oui"
)

// newFor is how long a device counts as new: only then may it turn out by itself to be one already known.
const newFor = 24 * time.Hour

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

// claim notes that a device reported a name with this key; added is false when it had before.
func claim(ctx context.Context, tx *sql.Tx, id int64, key string, now time.Time) (added bool, err error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO device_claim (device_id, claim, seen_at) VALUES (?, ?, ?)
		ON CONFLICT DO NOTHING`, id, key, now.UnixMilli())
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return n > 0, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE device_claim SET seen_at = max(seen_at, ?) WHERE device_id = ? AND claim = ?`,
		now.UnixMilli(), id, key)
	return false, err
}

// merged is a merge done in a transaction, for afterMerge.
type merged struct {
	from, to int64
	known    known
}

// match looks for the one other device that reported the same name as device id. Of the two the one seen first keeps
// its id: the later one is merged into it (ok), or, where that would give it something or the two may well be different
// devices, only noted as possibly the same. A name is the device's own claim, anyone can take one: so nothing is ever
// to be gained by it.
func (d *Devices) match(ctx context.Context, tx *sql.Tx, id int64, key string, now time.Time) (m merged, ok bool, err error) {
	pair, err := claimants(ctx, tx, key, now)
	if err != nil || len(pair) != 2 || (pair[0].id != id && pair[1].id != id) {
		return merged{}, false, err
	}
	older, newer := pair[0], pair[1]
	if newer.sameAsOff {
		return merged{}, false, nil
	}
	if factoryName(key) || !newer.isNew(now) || !older.gainless || older.lastSeen >= newer.firstSeen ||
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

// claimant is a device that reported a certain name.
type claimant struct {
	id                  int64
	firstSeen, lastSeen int64
	untouched           bool // by the owner: the default policy, no name
	gainless            bool // nothing to be gained by being it: the default policy, not muted, nothing declared normal
	randomMACs          bool // every one of them, if any
	sameAsOff           bool
}

func (c claimant) isNew(now time.Time) bool {
	return c.untouched && now.UnixMilli()-c.firstSeen < newFor.Milliseconds()
}

// claimants returns the devices with a key, the one seen first at the front. Three stand for any more.
func claimants(ctx context.Context, tx *sql.Tx, key string, now time.Time) ([]claimant, error) {
	rows, err := tx.QueryContext(ctx, `SELECT d.id, d.first_seen, d.last_seen, coalesce(d.policy_id, ?1) = ?1 AND d.name_owner = 0,
			coalesce(d.policy_id, ?1) = ?1 AND coalesce(d.muted_until, 0) <= ?2
				AND NOT EXISTS (SELECT 1 FROM normal n WHERE n.device_id = d.id AND n.source = 'owner'),
			coalesce((SELECT group_concat(m.mac, ' ') FROM device_mac m WHERE m.device_id = d.id), ''), d.same_as_off
		FROM device_claim c JOIN device d ON d.id = c.device_id
		WHERE c.claim = ?3 ORDER BY d.first_seen, d.id LIMIT 3`, filter.DefaultPolicy, now.UnixMilli(), key)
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

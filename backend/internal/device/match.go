package device

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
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
	if err != nil || !strings.ContainsFunc(key, func(r rune) bool { return !unicode.IsDigit(r) }) {
		return ""
	}
	addr = addr.Unmap()
	if slices.ContainsFunc(spelled(addr), func(s string) bool { return strings.Contains(key, s) }) ||
		spelledInParts(firstLabel(name), addr) {
		return ""
	}
	return key
}

// spelled returns how an unmapped address reads in a key, which has no separators.
func spelled(ip netip.Addr) []string {
	if ip.Is4() {
		b := ip.As4()
		return []string{
			fmt.Sprintf("%d%d%d%d", b[0], b[1], b[2], b[3]),
			fmt.Sprintf("%03d%03d%03d%03d", b[0], b[1], b[2], b[3]),
			hex.EncodeToString(b[:]),
		}
	}
	b := ip.As16()
	return []string{hex.EncodeToString(b[:]), hex.EncodeToString(b[8:])}
}

// spelledInParts reports whether a label has parts of an unmapped address in it, in any order: two of its octets or
// groups, or the last octet alone, as in "dhcp-105". One other number is no sign, "pixel-8" has it from its maker.
func spelledInParts(label string, ip netip.Addr) bool {
	if ip.Is4() {
		b := ip.As4()
		runs := numbers(strings.FieldsFunc(label, func(r rune) bool { return r < '0' || r > '9' }), 10)
		return slices.Contains(runs, uint64(b[3])) ||
			inCommon(runs, []uint64{uint64(b[0]), uint64(b[1]), uint64(b[2]), uint64(b[3])}) >= 2
	}
	b := ip.As16()
	var groups []uint64
	for group := range slices.Chunk(b[:], 2) {
		if g := binary.BigEndian.Uint16(group); g != 0 {
			groups = append(groups, uint64(g))
		}
	}
	tokens := strings.FieldsFunc(label, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	return inCommon(numbers(tokens, 16), groups) >= 2
}

// numbers returns those of parts that are a number of 16 bits, leading zeros or not.
func numbers(parts []string, base int) []uint64 {
	var out []uint64
	for _, s := range parts {
		if n, err := strconv.ParseUint(s, base, 16); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// inCommon counts the numbers a and b share, each occurrence once: a single 10 is not two octets of 10.10.1.5.
func inCommon(a, b []uint64) (n int) {
	left := slices.Clone(b)
	for _, v := range a {
		if i := slices.Index(left, v); i >= 0 {
			left = slices.Delete(left, i, i+1)
			n++
		}
	}
	return n
}

// Who told a name, as device_claim has it.
const (
	sourcePTR       = "ptr"
	sourceAnnounced = "announced"
)

// claim notes that source told a name of a device with this key. fresh is false when either source had before, and that
// still counts.
func claim(ctx context.Context, tx *sql.Tx, id int64, source, key string, now time.Time) (fresh bool, err error) {
	if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM device_claim
		WHERE device_id = ? AND claim = ? AND seen_at >= ?)`, id, key, now.Add(-claimAge).UnixMilli()).
		Scan(&fresh); err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO device_claim (device_id, source, claim, seen_at) VALUES (?, ?, ?, ?)
		ON CONFLICT DO UPDATE SET seen_at = max(seen_at, excluded.seen_at)`, id, source, key, now.UnixMilli())
	return fresh, err
}

// unclaim deletes the keys of a device from source other than key, the one it tells now, "" for none.
func unclaim(ctx context.Context, tx *sql.Tx, id int64, source, key string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM device_claim WHERE device_id = ? AND source = ? AND claim <> ?`,
		id, source, key)
	return err
}

// merged is a merge done in a transaction, for afterMerge.
type merged struct {
	from, to int64
	known    known
}

// undecided returns the new devices that reported a name an older one did before, and that nothing was decided about
// although the time to wait for the older one is over. A suggestion by what they look up is no decision: a name may merge.
func (d *Devices) undecided(ctx context.Context, now time.Time) ([]undecided, error) {
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT DISTINCT d.id, c.claim
		FROM device d JOIN device_claim c ON c.device_id = d.id
		WHERE d.first_seen > ?1 AND d.first_seen <= ?2 AND (d.same_as IS NULL OR d.same_as_why = '`+whyLookups+`')
			AND d.same_as_off = 0 AND c.seen_at >= ?3
			AND EXISTS (SELECT 1 FROM device_claim oc JOIN device o ON o.id = oc.device_id
				WHERE oc.claim = c.claim AND oc.seen_at >= ?3 AND o.same_as_off = 0
					AND (o.first_seen, o.id) < (d.first_seen, d.id))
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

// afterMerges is afterMerge for each of merges, which one transaction made. It returns the devices merged away.
func (d *Devices) afterMerges(merges []merged) (gone []int64) {
	for i, m := range merges {
		to := m.to
		for _, later := range merges[i+1:] {
			if later.from == to { // gone as well by now: nobody could do anything with it
				to = later.to
			}
		}
		d.afterMerge(m, to)
		gone = append(gone, m.from)
	}
	return gone
}

// match looks for the one other device that reported the same name as device id. Of the two the one seen first keeps
// its id: the later one is merged into it (ok), or, where that would give either something or the two may well be
// different devices, only noted as possibly the same. Neither before the later one is there for quietFor: a later round
// decides. A name is the device's own claim, anyone can take one: so nothing is ever to be gained by it. Nor may it lift
// a freeze or a ban or hand it on: a frozen or banned device is only ever noted.
func (d *Devices) match(ctx context.Context, tx *sql.Tx, id int64, key string, now time.Time) (m merged, ok bool, err error) {
	pair, err := claimants(ctx, tx, key, now)
	if err != nil || len(pair) != 2 || (pair[0].id != id && pair[1].id != id) {
		return merged{}, false, err
	}
	older, newer := pair[0], pair[1]
	if older.sameAsOff || newer.sameAsOff || now.UnixMilli()-newer.firstSeen < quietFor.Milliseconds() {
		return merged{}, false, nil
	}
	// last_seen lags by up to stampEvery. After a restart it is all there is: accepted.
	lastSeen := max(older.lastSeen, d.asked[older.id].UnixMilli())
	if factoryName(key) || !newer.isNew(now) || !newer.gainless || !older.gainless || lastSeen >= newer.firstSeen ||
		!older.randomMACs || !newer.randomMACs {
		return merged{}, false, note(ctx, tx, newer.id, older.id, whyName)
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
	err := d.notSame(ctx, id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("decline a suggestion: %w", err)
	}
	return err
}

func (d *Devices) notSame(ctx context.Context, id int64) error {
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := unnoteReverse(ctx, tx, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE device SET same_as = NULL, same_as_why = '', same_as_off = 1 WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// note suggests that device id is the device other.
func note(ctx context.Context, tx *sql.Tx, id, other int64, why string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE device SET same_as = ?, same_as_why = ? WHERE id = ?`, other, why, id); err != nil {
		return err
	}
	return unnoteReverse(ctx, tx, id)
}

// unnoteReverse takes back that the device id is suggested to be is suggested to be id: the owner would be asked twice.
func unnoteReverse(ctx context.Context, tx *sql.Tx, id int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE device SET same_as = NULL, same_as_why = ''
		WHERE same_as = ?1 AND id = (SELECT same_as FROM device WHERE id = ?1)`, id)
	return err
}

func (c claimant) isNew(now time.Time) bool {
	return c.untouched && now.UnixMilli()-c.firstSeen < newFor.Milliseconds()
}

// gainlessSQL is whether a device, d, has nothing another would gain by being taken for it, nor lose by it: ?1 is the
// default policy, ?2 now.
const gainlessSQL = `coalesce(d.policy_id, ?1) = ?1 AND coalesce(d.muted_until, 0) <= ?2
	AND d.frozen_at IS NULL AND d.banned_at IS NULL
	AND NOT EXISTS (SELECT 1 FROM normal n WHERE n.device_id = d.id AND n.source = 'owner')`

// claimants returns the devices that reported a key within claimAge, the one seen first at the front. Three stand for
// any more.
func claimants(ctx context.Context, tx *sql.Tx, key string, now time.Time) ([]claimant, error) {
	rows, err := tx.QueryContext(ctx, `SELECT d.id, d.first_seen, d.last_seen, coalesce(d.policy_id, ?1) = ?1 AND d.name_owner = 0,
			`+gainlessSQL+`,
			coalesce((SELECT group_concat(m.mac, ' ') FROM device_mac m WHERE m.device_id = d.id), ''), d.same_as_off
		FROM device d WHERE d.id IN (SELECT c.device_id FROM device_claim c WHERE c.claim = ?3 AND c.seen_at >= ?4)
		ORDER BY d.first_seen, d.id LIMIT 3`,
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

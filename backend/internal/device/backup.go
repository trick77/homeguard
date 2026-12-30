package device

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/trick77/homeguard/internal/filter"
)

const (
	// maxBackupAddrs of one device: privacy extensions give it a new one every day.
	maxBackupAddrs = 16
	// maxLookedUpRunes is far above any name a lookup returns.
	maxLookedUpRunes = 1024
)

// Backup is what a backup holds of a device the owner named, put into a policy, froze or banned.
type Backup struct {
	MACs []string `json:"macs"` // the most recently seen first, none for unknown
	// MAC is the first of MACs, "" for none: a version from before a device could have several reads and writes only
	// this one. CheckBackup moves it to MACs.
	MAC       string   `json:"mac,omitempty"`
	Addresses []string `json:"addresses"` // the last known ones, sorted
	Name      string   `json:"name"`
	NameOwner bool     `json:"nameOwner"` // the owner chose it, no reverse lookup did
	Policy    string   `json:"policy"`    // its name
	// Frozen is what a frozen device may ask for, sorted; nil, as in a file from before there was such a thing: it is not
	// frozen.
	Frozen *[]string `json:"frozen,omitempty"`
	Banned bool      `json:"banned,omitempty"`
}

// Backup reads the devices that carry configuration, sorted by what they are known by.
func (d *Devices) Backup(ctx context.Context, tx *sql.Tx) ([]Backup, error) {
	rows, err := tx.QueryContext(ctx, `SELECT d.name, d.name_owner, p.name,
			(SELECT json_group_array(mac) FROM
				(SELECT m.mac FROM device_mac m WHERE m.device_id = d.id ORDER BY m.last_seen DESC, m.mac = d.mac DESC, m.mac)),
			(SELECT json_group_array(ip) FROM
				(SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY last_seen DESC, ip LIMIT ?)),
			iif(d.frozen_at IS NULL, NULL, (SELECT json_group_array(domain) FROM
				(SELECT domain FROM frozen_domain WHERE device_id = d.id ORDER BY domain))),
			d.banned_at IS NOT NULL
		FROM device d JOIN policy p ON p.id = coalesce(d.policy_id, ?)
		WHERE d.name_owner = 1 OR d.policy_id IS NOT NULL OR d.frozen_at IS NOT NULL
			OR d.banned_at IS NOT NULL`,
		maxBackupAddrs, filter.DefaultPolicy)
	if err != nil {
		return nil, fmt.Errorf("read devices: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Backup{}
	for rows.Next() {
		var (
			name, policy, macs, addresses string
			owner, banned                 bool
			domains                       sql.NullString
		)
		if err := rows.Scan(&name, &owner, &policy, &macs, &addresses, &domains, &banned); err != nil {
			return nil, fmt.Errorf("read devices: %w", err)
		}
		b := Backup{Name: name, NameOwner: owner, Policy: policy, Banned: banned}
		if domains.Valid {
			b.Frozen = &[]string{}
			if err := json.Unmarshal([]byte(domains.String), b.Frozen); err != nil {
				return nil, fmt.Errorf("read devices: %w", err)
			}
			*b.Frozen = slices.DeleteFunc(*b.Frozen, func(domain string) bool {
				_, ok := freezable(domain)
				return !ok
			})
		}
		if err := errors.Join(json.Unmarshal([]byte(macs), &b.MACs),
			json.Unmarshal([]byte(addresses), &b.Addresses)); err != nil {
			return nil, fmt.Errorf("read devices: %w", err)
		}
		if len(b.MACs) == 0 && len(b.Addresses) == 0 {
			continue // nothing to know it by
		}
		if len(b.MACs) != 0 {
			b.MAC = b.MACs[0]
		}
		slices.Sort(b.Addresses)
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read devices: %w", err)
	}
	slices.SortFunc(out, func(x, y Backup) int {
		return cmp.Or(slices.Compare(x.MACs, y.MACs), slices.Compare(x.Addresses, y.Addresses))
	})
	return out, nil
}

// CheckBackup returns the devices in the form they are stored in, those with a MAC first. hasPolicy knows the policies
// of the file. Its error names the entry.
func CheckBackup(bs []Backup, hasPolicy func(name string) bool) ([]Backup, error) {
	if bs == nil {
		return nil, fmt.Errorf("devices: %w: they are missing", ErrInvalid)
	}
	out := make([]Backup, 0, len(bs))
	seen := make(map[string]bool)
	for i, b := range bs {
		c, err := b.checked()
		if err == nil && !hasPolicy(c.Policy) {
			err = fmt.Errorf("%w: its profile is not in the file", ErrInvalid)
		}
		if err == nil {
			for _, known := range slices.Concat(c.MACs, c.Addresses) {
				if seen[known] {
					err = fmt.Errorf("%w: another one has one of its MACs or addresses", ErrInvalid)
				}
				seen[known] = true
			}
		}
		if err != nil {
			return nil, fmt.Errorf("device %d %.80q: %w", i+1, b.Name, err)
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(x, y Backup) int {
		switch {
		case (len(x.MACs) == 0) == (len(y.MACs) == 0):
			return 0
		case len(x.MACs) != 0:
			return -1
		}
		return 1
	})
	return out, nil
}

func (b Backup) checked() (Backup, error) {
	macs := slices.Clone(b.MACs)
	if b.MAC != "" {
		macs = append(macs, b.MAC)
	}
	b.MAC, b.MACs = "", make([]string, 0, len(macs))
	for _, s := range macs {
		mac, err := net.ParseMAC(s)
		if err != nil {
			return b, fmt.Errorf("%w: one of its MACs is none", ErrInvalid)
		}
		if s = mac.String(); !slices.Contains(b.MACs, s) {
			b.MACs = append(b.MACs, s)
		}
	}
	addresses := make([]string, 0, len(b.Addresses))
	for i, s := range b.Addresses {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return b, fmt.Errorf("%w: its address %d is none", ErrInvalid, i+1)
		}
		if s = ip.Unmap().WithZone("").String(); !slices.Contains(addresses, s) {
			addresses = append(addresses, s)
		}
	}
	b.Addresses = addresses
	if len(b.MACs) == 0 && len(b.Addresses) == 0 {
		return b, fmt.Errorf("%w: it has neither a MAC nor an address", ErrInvalid)
	}
	if b.Frozen != nil {
		domains := make([]string, 0, len(*b.Frozen))
		for _, s := range *b.Frozen {
			// Skipped, not refused: an earlier version wrote those too.
			if domain, ok := freezable(s); ok {
				domains = append(domains, domain)
			}
		}
		b.Frozen = &domains
	}
	b.Name = strings.TrimSpace(b.Name)
	limit := maxLookedUpRunes
	if b.NameOwner {
		limit = maxNameRunes
	}
	switch {
	case b.NameOwner && b.Name == "":
		return b, fmt.Errorf("%w: the owner's name for it is empty", ErrInvalid)
	case utf8.RuneCountInString(b.Name) > limit:
		return b, fmt.Errorf("%w: the name is longer than %d characters", ErrInvalid, limit)
	case strings.ContainsFunc(b.Name, unicode.IsControl):
		return b, fmt.Errorf("%w: the name has a control character", ErrInvalid)
	}
	return b, nil
}

// RestoreTx gives the devices of bs, which CheckBackup returned, their name, policy and frozen domains; all others end
// in the default policy, neither frozen nor banned. One is found by any of its MACs, else by an address, and gets those
// of its MACs nobody has here. Where they are several devices here, all get the policy and are frozen or banned, the one
// seen last gets the name. Neither asks for a visible MAC or a finished profile: only a MAC is ever refused anything. One
// that is not there is created, as never seen: it has its policy when it asks for the first time. policies are the ids
// by name. skipped names those that turned out to be a device an earlier one of the file is already, and those nothing
// here will be recognised as: another device has their addresses, and no MAC is visible. Nothing in memory follows
// before AfterRestore.
func (d *Devices) RestoreTx(
	ctx context.Context, tx *sql.Tx, bs []Backup, policies map[string]int64,
) (skipped []string, err error) {
	for _, q := range []string{
		`UPDATE device SET policy_id = NULL, frozen_at = NULL, banned_at = NULL
			WHERE policy_id IS NOT NULL OR frozen_at IS NOT NULL OR banned_at IS NOT NULL`,
		`DELETE FROM frozen_domain`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return nil, fmt.Errorf("restore devices: %w", err)
		}
	}
	taken := make(map[int64]bool, len(bs))
	for _, b := range bs {
		id, others, err := find(ctx, tx, b)
		reachable := true
		if err == nil && id == 0 {
			id, reachable, err = d.create(ctx, tx, b)
		}
		if err != nil {
			return nil, fmt.Errorf("restore devices: %w", err)
		}
		for _, other := range others {
			if taken[other] { // an earlier entry's own
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE device SET policy_id = nullif(?, ?) WHERE id = ?`,
				policies[b.Policy], filter.DefaultPolicy, other); err != nil {
				return nil, fmt.Errorf("restore devices: %w", err)
			}
			if err := errors.Join(storeFrozen(ctx, tx, other, b.Frozen), storeBanned(ctx, tx, other, b.Banned)); err != nil {
				return nil, fmt.Errorf("restore devices: %w", err)
			}
		}
		if taken[id] || !reachable {
			skipped = append(skipped, cmp.Or(b.Name, slices.Concat(b.Addresses, b.MACs)[0])) // it has one of them
		}
		if taken[id] {
			continue
		}
		taken[id] = true
		if err := addMACs(ctx, tx, id, b.MACs); err != nil {
			return nil, fmt.Errorf("restore devices: %w", err)
		}
		// As Rename: "" leaves a name that was looked up alone, and one that is not the owner's is looked up again.
		if _, err := tx.ExecContext(ctx, `UPDATE device SET
			name = iif(?1 <> '', ?1, iif(name_owner = 1, auto_name, name)),
			auto_name = iif(?2, iif(name_owner = 1, auto_name, name), ''),
			name_owner = ?2, name_checked_at = iif(?2, name_checked_at, NULL), policy_id = nullif(?3, ?4) WHERE id = ?5`,
			b.Name, b.NameOwner, policies[b.Policy], filter.DefaultPolicy, id); err != nil {
			return nil, fmt.Errorf("restore devices: %w", err)
		}
		if err := errors.Join(storeFrozen(ctx, tx, id, b.Frozen), storeBanned(ctx, tx, id, b.Banned)); err != nil {
			return nil, fmt.Errorf("restore devices: %w", err)
		}
	}
	return skipped, nil
}

// find returns the device b is, 0 for none, and the others its MACs lead to.
func find(ctx context.Context, tx *sql.Tx, b Backup) (id int64, others []int64, err error) {
	byMAC, err := ownersOf(ctx, tx, b.MACs)
	if err != nil {
		return 0, nil, err
	}
	if len(byMAC) != 0 {
		return byMAC[0], byMAC[1:], nil
	}
	addresses, err := json.Marshal(b.Addresses)
	if err != nil {
		return 0, nil, err
	}
	// Where MACs are not visible it is known by its address alone. A device with another MAC is another device.
	err = tx.QueryRowContext(ctx, `SELECT device_id FROM device_addr a WHERE ip IN (SELECT value FROM json_each(?1))
		AND (?2 OR NOT EXISTS (SELECT 1 FROM device_mac m WHERE m.device_id = a.device_id))
		ORDER BY last_seen DESC, ip LIMIT 1`, string(addresses), len(b.MACs) == 0).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	return id, nil, err
}

// ownersOf returns the devices that have one of macs, each once, the one last seen under one of them first.
func ownersOf(ctx context.Context, tx *sql.Tx, macs []string) ([]int64, error) {
	list, err := json.Marshal(macs)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT device_id FROM device_mac WHERE mac IN (SELECT value FROM json_each(?))
		ORDER BY last_seen DESC, mac`, string(list))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// addMACs gives a device those of macs nobody has, as never seen.
func addMACs(ctx context.Context, tx *sql.Tx, id int64, macs []string) error {
	for _, mac := range macs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined)
			VALUES (?, ?, 0, 0, ?) ON CONFLICT (mac) DO NOTHING`, mac, id, JoinedSeen); err != nil {
			return err
		}
	}
	return nil
}

// create adds b as lookup does, under an id no deleted device had, with 0 for never seen. An address another device has
// by now stays with it. reachable is false when that is so for all of them and the neighbour table holds none.
func (d *Devices) create(ctx context.Context, tx *sql.Tx, b Backup) (id int64, reachable bool, err error) {
	mac := ""
	if len(b.MACs) != 0 {
		mac = b.MACs[0]
	}
	if err := tx.QueryRowContext(ctx, `INSERT INTO device (id, mac, first_seen, last_seen) VALUES (1 + max(
		coalesce((SELECT max(id) FROM device), 0),
		coalesce((SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?), 0)), nullif(?, ''), 0, 0)
		RETURNING id`, keyLastID, mac).Scan(&id); err != nil {
		return 0, false, err
	}
	if err := addMACs(ctx, tx, id, b.MACs); err != nil {
		return 0, false, err
	}
	reachable = len(b.Addresses) == 0
	for _, ip := range b.Addresses {
		res, err := tx.ExecContext(ctx, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES (?, ?, 0)
			ON CONFLICT (ip) DO NOTHING`, ip, id)
		if err != nil {
			return 0, false, err
		}
		stored, err := res.RowsAffected()
		if err != nil {
			return 0, false, err
		}
		reachable = reachable || stored > 0 || d.seesMAC(ip)
	}
	return id, reachable, nil
}

// seesMAC reports whether the neighbour table holds ip: then whoever asks is known by the MAC.
func (d *Devices) seesMAC(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || d.opt.MAC == nil {
		return false
	}
	_, ok := d.opt.MAC(addr)
	return ok
}

// AfterRestore brings the memory in step once the transaction of RestoreTx is committed. Unlike Load it never leaves a
// moment, nor after an error the devices, without their policies and frozen domains: queries are being answered.
func (d *Devices) AfterRestore(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.cache)   // a created device may have the id of one deleted other than by Remove or a merge
	d.naming.reset() // names that were looked up are looked up again
	fresh := &Devices{opt: d.opt, policies: newPolicies(), frozen: newFrozen()}
	if err := fresh.Load(ctx); err != nil {
		return err
	}
	d.frozen.replace(fresh.frozen)
	d.policies.mu.Lock()
	defer d.policies.mu.Unlock()
	d.policies.byMAC, d.policies.byIP = fresh.policies.byMAC, fresh.policies.byIP
	return nil
}

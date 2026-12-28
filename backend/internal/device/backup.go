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

// Backup is what a backup holds of a device the owner named or put into a policy.
type Backup struct {
	MAC       string   `json:"mac"`       // "" for unknown
	Addresses []string `json:"addresses"` // the last known ones, sorted
	Name      string   `json:"name"`
	NameOwner bool     `json:"nameOwner"` // the owner chose it, no reverse lookup did
	Policy    string   `json:"policy"`    // its name
}

// Backup reads the devices that carry configuration, sorted by what they are known by.
func (d *Devices) Backup(ctx context.Context, tx *sql.Tx) ([]Backup, error) {
	rows, err := tx.QueryContext(ctx, `SELECT coalesce(d.mac, ''), d.name, d.name_owner, p.name,
			(SELECT json_group_array(ip) FROM
				(SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY last_seen DESC, ip LIMIT ?))
		FROM device d JOIN policy p ON p.id = coalesce(d.policy_id, ?)
		WHERE d.name_owner = 1 OR d.policy_id IS NOT NULL`, maxBackupAddrs, filter.DefaultPolicy)
	if err != nil {
		return nil, fmt.Errorf("read devices: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Backup{}
	for rows.Next() {
		var (
			mac, name, policy, addresses string
			owner                        bool
		)
		if err := rows.Scan(&mac, &name, &owner, &policy, &addresses); err != nil {
			return nil, fmt.Errorf("read devices: %w", err)
		}
		b := Backup{MAC: mac, Name: name, NameOwner: owner, Policy: policy}
		if err := json.Unmarshal([]byte(addresses), &b.Addresses); err != nil {
			return nil, fmt.Errorf("read devices: %w", err)
		}
		if b.MAC == "" && len(b.Addresses) == 0 {
			continue // nothing to know it by
		}
		slices.Sort(b.Addresses)
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read devices: %w", err)
	}
	slices.SortFunc(out, func(x, y Backup) int {
		return cmp.Or(cmp.Compare(x.MAC, y.MAC), slices.Compare(x.Addresses, y.Addresses))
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
			for _, known := range append([]string{c.MAC}, c.Addresses...) {
				if known != "" && seen[known] {
					err = fmt.Errorf("%w: another one has its MAC or one of its addresses", ErrInvalid)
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
		case (x.MAC == "") == (y.MAC == ""):
			return 0
		case x.MAC != "":
			return -1
		}
		return 1
	})
	return out, nil
}

func (b Backup) checked() (Backup, error) {
	if b.MAC != "" {
		mac, err := net.ParseMAC(b.MAC)
		if err != nil {
			return b, fmt.Errorf("%w: its MAC is none", ErrInvalid)
		}
		b.MAC = mac.String()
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
	if b.MAC == "" && len(b.Addresses) == 0 {
		return b, fmt.Errorf("%w: it has neither a MAC nor an address", ErrInvalid)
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

// RestoreTx gives the devices of bs, which CheckBackup returned, their name and policy, and puts all others into the
// default policy. One is found by its MAC, else by an address. One that is not there is created, as never seen: it has
// its policy when it asks for the first time. policies are the ids by name. skipped names those that turned out to be a
// device an earlier one of the file is already, and those nothing here will be recognised as: another device has their
// addresses, and no MAC is visible. Nothing in memory follows before AfterRestore.
func (d *Devices) RestoreTx(
	ctx context.Context, tx *sql.Tx, bs []Backup, policies map[string]int64,
) (skipped []string, err error) {
	if _, err := tx.ExecContext(ctx, `UPDATE device SET policy_id = NULL WHERE policy_id IS NOT NULL`); err != nil {
		return nil, fmt.Errorf("restore devices: %w", err)
	}
	taken := make(map[int64]bool, len(bs))
	for _, b := range bs {
		id, err := find(ctx, tx, b)
		reachable := true
		if err == nil && id == 0 {
			id, reachable, err = d.create(ctx, tx, b)
		}
		if err != nil {
			return nil, fmt.Errorf("restore devices: %w", err)
		}
		if taken[id] || !reachable {
			skipped = append(skipped, cmp.Or(b.Name, b.Addresses[0])) // one found by its MAC is neither
		}
		if taken[id] {
			continue
		}
		taken[id] = true
		// As Rename: "" leaves a name that was looked up alone, and one that is not the owner's is looked up again.
		if _, err := tx.ExecContext(ctx, `UPDATE device SET name = iif(?1 = '' AND name_owner = 0, name, ?1),
			name_owner = ?2, name_checked_at = iif(?2, name_checked_at, NULL), policy_id = nullif(?3, ?4) WHERE id = ?5`,
			b.Name, b.NameOwner, policies[b.Policy], filter.DefaultPolicy, id); err != nil {
			return nil, fmt.Errorf("restore devices: %w", err)
		}
	}
	return skipped, nil
}

// find returns the device b is, 0 for none.
func find(ctx context.Context, tx *sql.Tx, b Backup) (id int64, err error) {
	if b.MAC != "" {
		err := tx.QueryRowContext(ctx, `SELECT id FROM device WHERE mac = ?`, b.MAC).Scan(&id)
		if !errors.Is(err, sql.ErrNoRows) {
			return id, err
		}
	}
	addresses, err := json.Marshal(b.Addresses)
	if err != nil {
		return 0, err
	}
	// Where MACs are not visible it is known by its address alone. A device with another MAC is another device.
	err = tx.QueryRowContext(ctx, `SELECT a.device_id FROM device_addr a JOIN device d ON d.id = a.device_id
		WHERE a.ip IN (SELECT value FROM json_each(?1)) AND (?2 = '' OR d.mac IS NULL)
		ORDER BY a.last_seen DESC, a.ip LIMIT 1`, string(addresses), b.MAC).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// create adds b as lookup does, under an id Remove never deleted, with 0 for never seen. An address another device has
// by now stays with it. reachable is false when that is so for all of them and the neighbour table holds none.
func (d *Devices) create(ctx context.Context, tx *sql.Tx, b Backup) (id int64, reachable bool, err error) {
	if err := tx.QueryRowContext(ctx, `INSERT INTO device (id, mac, first_seen, last_seen) VALUES (1 + max(
		coalesce((SELECT max(id) FROM device), 0),
		coalesce((SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?), 0)), nullif(?, ''), 0, 0)
		RETURNING id`, keyLastID, b.MAC).Scan(&id); err != nil {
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
// moment, nor after an error the devices, without their policies: queries are being answered.
func (d *Devices) AfterRestore(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.cache) // a created device may have the id of one that was merged
	fresh := &Devices{opt: d.opt, policies: newPolicies()}
	if err := fresh.Load(ctx); err != nil {
		return err
	}
	d.policies.mu.Lock()
	defer d.policies.mu.Unlock()
	d.policies.byMAC, d.policies.byIP = fresh.policies.byMAC, fresh.policies.byIP
	return nil
}

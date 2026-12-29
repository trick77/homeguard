package dnsconf

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/store"
)

const maxDecoys = 100

// Decoys returns the owner's decoy names, sorted.
func (c *Conf) Decoys(ctx context.Context) ([]Decoy, error) { return readDecoys(ctx, c.opt.DB) }

func readDecoys(ctx context.Context, db querier) ([]Decoy, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, name FROM decoy ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("read decoy names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Decoy{}
	for rows.Next() {
		var d Decoy
		if err := rows.Scan(&d.ID, &d.Name); err != nil {
			return nil, fmt.Errorf("read decoy names: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read decoy names: %w", err)
	}
	return out, nil
}

// AddDecoy stores a decoy name. ErrInvalid, with what is wrong, for one that would hit names in use.
func (c *Conf) AddDecoy(ctx context.Context, name string) (Decoy, error) {
	name, err := parseDecoy(name)
	if err != nil {
		return Decoy{}, err
	}
	if err := notLocal(name, c.opt.Local); err != nil {
		return Decoy{}, err
	}
	// Before the transaction: it holds the write lock, and the query log is long.
	devices, err := c.askedBy(ctx, name)
	if err != nil {
		return Decoy{}, fmt.Errorf("add decoy name: %w", err)
	}
	d := Decoy{Name: name}
	var all []Decoy
	err = c.change(ctx, "add decoy name", func(ctx context.Context, tx *sql.Tx) error {
		have, err := readDecoys(ctx, tx)
		if err != nil {
			return err
		}
		if err := decoyFits(name, names(have)); err != nil {
			return err
		}
		rewrites, err := readRewrites(ctx, tx)
		if err != nil {
			return err
		}
		if err := notRewritten(name, rewrites); err != nil {
			return err
		}
		if err := notInUse(name, devices); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO decoy (name, created_at) VALUES (?, ?) RETURNING id`,
			name, c.opt.Now().UnixMilli()).Scan(&d.ID); err != nil {
			return err
		}
		all, err = readDecoys(ctx, tx)
		return err
	}, func() { c.opt.OnDecoys(names(all)) })
	if err != nil {
		return Decoy{}, err
	}
	return d, nil
}

// RemoveDecoy deletes a decoy name, ErrNotFound when there is none with this id.
func (c *Conf) RemoveDecoy(ctx context.Context, id int64) error {
	var all []Decoy
	return c.change(ctx, "remove decoy name", func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM decoy WHERE id = ?`, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		all, err = readDecoys(ctx, tx)
		return err
	}, func() { c.opt.OnDecoys(names(all)) })
}

func names(ds []Decoy) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.Name)
	}
	return out
}

// parseDecoy brings name into the form it is stored in.
func parseDecoy(name string) (string, error) {
	n := filter.Normalize(strings.TrimSpace(name))
	if !isName(n) {
		return "", fmt.Errorf("%w: %q is not a name", ErrInvalid, name)
	}
	// A single label the list does not know is its own suffix by default, and a fine decoy.
	if suffix, icann := publicsuffix.PublicSuffix(n); suffix == n && (icann || strings.Contains(n, ".")) {
		return "", fmt.Errorf("%w: %s is a public suffix, everything registered below it would be a decoy", ErrInvalid, n)
	}
	return n, nil
}

// decoyFits checks name against the decoys there are.
func decoyFits(name string, have []string) error {
	for _, h := range have {
		switch {
		case h == name:
			return fmt.Errorf("%w: %s is a decoy name already", ErrInvalid, name)
		case below(name, h):
			return fmt.Errorf("%w: the decoy name %s covers %s already", ErrInvalid, h, name)
		case below(h, name):
			return fmt.Errorf("%w: %s would cover the decoy name %s, remove that one first", ErrInvalid, name, h)
		}
	}
	if len(have) >= maxDecoys {
		return fmt.Errorf("%w: at most %d decoy names", ErrInvalid, maxDecoys)
	}
	return nil
}

func notRewritten(name string, rewrites []Rewrite) error {
	for _, r := range rewrites {
		if clash(name, r.Domain) {
			return fmt.Errorf("%w: the rewrite of %s answers %s or a name below it", ErrInvalid, r.Domain, name)
		}
	}
	return nil
}

// clash reports whether a rewrite of domain, a name or "*.name", answers a name the decoy covers: the decoy goes first,
// so the rewrite would be without effect there.
func clash(decoy, domain string) bool {
	base, wildcard := strings.CutPrefix(domain, "*.")
	return below(base, decoy) || wildcard && below(decoy, base)
}

// below reports whether name is domain or under it.
func below(name, domain string) bool {
	rest, ok := strings.CutSuffix(name, domain)
	return ok && (rest == "" || strings.HasSuffix(rest, "."))
}

// notLocal refuses a name that is or covers one of the home network's own domains: every device would ask for the decoy.
// One below them is fine.
func notLocal(name string, local []string) error {
	for _, l := range local {
		if below(l, name) {
			return fmt.Errorf("%w: %s would make every name of your local domain %s a decoy", ErrInvalid, name, l)
		}
	}
	return nil
}

// askedBy counts the devices that asked for name or one below it: by the query log, and by the profiles, which go back
// further but know registrable domains only and no local names. A hit on a decoy is no use of the name: one that was
// removed can come back.
func (c *Conf) askedBy(ctx context.Context, name string) (devices int, err error) {
	err = c.opt.DB.QueryRowContext(ctx, `SELECT count(*) FROM (
		SELECT device_id FROM device_domain WHERE domain = ?1 OR domain LIKE ?2 ESCAPE '\'
		UNION SELECT device_id FROM query WHERE device_id IS NOT NULL AND note <> ?3
			AND (name = ?1 OR name LIKE ?2 ESCAPE '\'))`,
		name, "%."+strings.ReplaceAll(name, "_", `\_`), // a name holds no other wildcard
		store.NoteDecoy).Scan(&devices)
	return devices, err
}

func notInUse(name string, devices int) error {
	switch devices {
	case 0:
		return nil
	case 1:
		return fmt.Errorf("%w: 1 device uses %s already", ErrInvalid, name)
	}
	return fmt.Errorf("%w: %d devices use %s already", ErrInvalid, devices, name)
}

// restoreDecoys makes the decoy names what b says.
func (b CheckedBackup) restoreDecoys(ctx context.Context, tx *sql.Tx, now time.Time) error {
	have, err := readDecoys(ctx, tx)
	if err != nil {
		return err
	}
	for _, h := range have {
		if slices.Contains(b.decoys, h.Name) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM decoy WHERE id = ?`, h.ID); err != nil {
			return err
		}
	}
	for _, name := range b.decoys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO decoy (name, created_at) VALUES (?, ?)
			ON CONFLICT (name) DO NOTHING`, name, now.UnixMilli()); err != nil {
			return err
		}
	}
	return nil
}

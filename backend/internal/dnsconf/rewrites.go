package dnsconf

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"

	"github.com/trick77/homeguard/internal/filter"
)

const maxRewrites = 1000

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Rewrites returns the owner's own answers, sorted by domain, then answer.
func (c *Conf) Rewrites(ctx context.Context) ([]Rewrite, error) { return readRewrites(ctx, c.opt.DB) }

func readRewrites(ctx context.Context, db querier) ([]Rewrite, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, domain, answer FROM rewrite ORDER BY domain, answer`)
	if err != nil {
		return nil, fmt.Errorf("read rewrites: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Rewrite{}
	for rows.Next() {
		var r Rewrite
		if err := rows.Scan(&r.ID, &r.Domain, &r.Answer); err != nil {
			return nil, fmt.Errorf("read rewrites: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read rewrites: %w", err)
	}
	return out, nil
}

// AddRewrite stores an answer for domain, a name or "*.name". A domain has either addresses or one name: ErrInvalid
// for a mix and for the name of a decoy, ErrExists for the same answer twice.
func (c *Conf) AddRewrite(ctx context.Context, domain, answer string) (Rewrite, error) {
	r, err := parseRewrite(domain, answer)
	if err != nil {
		return Rewrite{}, err
	}
	var all []Rewrite
	err = c.change(ctx, "add rewrite", func(ctx context.Context, tx *sql.Tx) error {
		have, err := readRewrites(ctx, tx)
		if err != nil {
			return err
		}
		if err := fits(r, have); err != nil {
			return err
		}
		decoys, err := readDecoys(ctx, tx)
		if err != nil {
			return err
		}
		for _, d := range decoys {
			if clash(d.Name, r.Domain) {
				return fmt.Errorf("%w: %s is a decoy name, a rewrite of %s would answer it or a name below it",
					ErrInvalid, d.Name, r.Domain)
			}
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO rewrite (domain, answer) VALUES (?, ?) RETURNING id`,
			r.Domain, r.Answer).Scan(&r.ID); err != nil {
			return err
		}
		all, err = readRewrites(ctx, tx)
		return err
	}, func() { c.opt.OnRewrites(all) })
	if err != nil {
		return Rewrite{}, err
	}
	return r, nil
}

// RemoveRewrite deletes a rewrite, ErrNotFound when there is none with this id.
func (c *Conf) RemoveRewrite(ctx context.Context, id int64) error {
	var all []Rewrite
	return c.change(ctx, "remove rewrite", func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM rewrite WHERE id = ?`, id)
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
		all, err = readRewrites(ctx, tx)
		return err
	}, func() { c.opt.OnRewrites(all) })
}

// parseRewrite brings both sides into the form they are stored in.
func parseRewrite(domain, answer string) (Rewrite, error) {
	r := Rewrite{Domain: filter.Normalize(strings.TrimSpace(domain)), Answer: filter.Normalize(strings.TrimSpace(answer))}
	if !isName(strings.TrimPrefix(r.Domain, "*.")) {
		return r, fmt.Errorf("%w: %q is not a domain", ErrInvalid, domain)
	}
	if ip, err := netip.ParseAddr(r.Answer); err == nil {
		ip = ip.Unmap()
		if ip.IsUnspecified() || ip.Zone() != "" {
			return r, fmt.Errorf("%w: %q cannot be an answer", ErrInvalid, answer)
		}
		r.Answer = ip.String()
		return r, nil
	}
	if !isName(r.Answer) {
		return r, fmt.Errorf("%w: %q is not an address or a domain", ErrInvalid, answer)
	}
	if r.Answer == r.Domain {
		return r, fmt.Errorf("%w: %s cannot point to itself", ErrInvalid, r.Domain)
	}
	return r, nil
}

// isName refuses a last label of digits only: that is a mistyped address such as 192.168.1.400, no top-level domain is.
func isName(name string) bool {
	last := name[strings.LastIndexByte(name, '.')+1:]
	return filter.ValidName(name) && strings.Trim(last, "0123456789") != ""
}

// fits checks r against the rewrites there are.
func fits(r Rewrite, have []Rewrite) error {
	var other *Rewrite
	for i, h := range have {
		if h.Domain != r.Domain {
			continue
		}
		if h.Answer == r.Answer {
			return ErrExists
		}
		other = &have[i]
	}
	if other != nil && (!isAddr(r.Answer) || !isAddr(other.Answer)) {
		return fmt.Errorf("%w: a domain has either addresses or exactly one name, %s has %s already",
			ErrInvalid, r.Domain, other.Answer)
	}
	if len(have) >= maxRewrites {
		return fmt.Errorf("%w: at most %d rewrites", ErrInvalid, maxRewrites)
	}
	return nil
}

func isAddr(answer string) bool {
	_, err := netip.ParseAddr(answer)
	return err == nil
}

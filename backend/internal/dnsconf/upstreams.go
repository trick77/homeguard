package dnsconf

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/trick77/homeguard/internal/dnsproxy"
)

// maxUpstreams is more than a query has time to ask one after the other.
const maxUpstreams = 8

// Upstreams returns the resolvers in the order they are asked. They are new values on every call.
func (c *Conf) Upstreams(ctx context.Context) ([]Upstream, error) {
	return readUpstreams(ctx, c.opt.DB)
}

func readUpstreams(ctx context.Context, db querier) ([]Upstream, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, address FROM upstream ORDER BY position, id`)
	if err != nil {
		return nil, fmt.Errorf("read upstreams: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Upstream{}
	for rows.Next() {
		var (
			u       Upstream
			address string
		)
		if err := rows.Scan(&u.ID, &address); err != nil {
			return nil, fmt.Errorf("read upstreams: %w", err)
		}
		if u.Upstream, err = dnsproxy.ParseUpstream(address); err != nil {
			return nil, fmt.Errorf("read upstream %d: %w", u.ID, err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read upstreams: %w", err)
	}
	return out, nil
}

// seedUpstreams stores the environment's upstreams while there are none. Without any the server would answer nothing.
func (c *Conf) seedUpstreams(ctx context.Context) error {
	return c.change(ctx, "upstreams", func(ctx context.Context, tx *sql.Tx) error {
		have, err := readUpstreams(ctx, tx)
		if err != nil || len(have) > 0 {
			return err
		}
		if len(c.opt.Upstreams) == 0 {
			return errors.New("none are stored yet, BACKEND_UPSTREAMS is required for the first start")
		}
		for i, u := range c.opt.Upstreams {
			// The same one twice was never a fault in the environment.
			if _, err := tx.ExecContext(ctx, `INSERT INTO upstream (position, address) VALUES (?, ?)
				ON CONFLICT (address) DO NOTHING`, i, u.Address()); err != nil {
				return err
			}
		}
		return nil
	}, func() {})
}

// AddUpstream stores an upstream, asked last. ErrInvalid when the address cannot be read, the upstream does not answer
// or there are too many, ErrExists when it is there already. No error quotes the address.
func (c *Conf) AddUpstream(ctx context.Context, address string) (Upstream, error) {
	p, err := dnsproxy.ParseUpstream(strings.TrimSpace(address))
	if err != nil {
		return Upstream{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	u := Upstream{Upstream: p}
	have, err := c.Upstreams(ctx)
	if err != nil {
		return Upstream{}, err
	}
	if err := fitsUpstream(u, have); err != nil {
		return Upstream{}, err
	}
	// Outside the lock and the transaction: it takes seconds when there is no answer.
	if err := c.opt.Probe(ctx, u); err != nil {
		return Upstream{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	err = c.changeUpstreams(ctx, "add upstream", func(ctx context.Context, tx *sql.Tx, have []Upstream) error {
		if err := fitsUpstream(u, have); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `INSERT INTO upstream (position, address)
			SELECT coalesce(max(position) + 1, 0), ? FROM upstream RETURNING id`, u.Address()).Scan(&u.ID)
	})
	if err != nil {
		return Upstream{}, err
	}
	return u, nil
}

// fitsUpstream checks u against the upstreams there are.
func fitsUpstream(u Upstream, have []Upstream) error {
	if slices.ContainsFunc(have, func(h Upstream) bool { return h.Address() == u.Address() }) {
		return ErrExists
	}
	if len(have) >= maxUpstreams {
		return fmt.Errorf("%w: at most %d upstreams", ErrInvalid, maxUpstreams)
	}
	return nil
}

// RemoveUpstream deletes an upstream, ErrNotFound when there is none with this id, ErrInvalid for the last one.
func (c *Conf) RemoveUpstream(ctx context.Context, id int64) error {
	return c.changeUpstreams(ctx, "remove upstream", func(ctx context.Context, tx *sql.Tx, have []Upstream) error {
		if !slices.ContainsFunc(have, func(h Upstream) bool { return h.ID == id }) {
			return ErrNotFound
		}
		if len(have) == 1 {
			return fmt.Errorf("%w: the last upstream cannot be removed", ErrInvalid)
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM upstream WHERE id = ?`, id)
		return err
	})
}

// OrderUpstreams sets the order they are asked in. ids are those of all upstreams, or it is ErrInvalid.
func (c *Conf) OrderUpstreams(ctx context.Context, ids []int64) error {
	return c.changeUpstreams(ctx, "order upstreams", func(ctx context.Context, tx *sql.Tx, have []Upstream) error {
		stored := make([]int64, 0, len(have))
		for _, h := range have {
			stored = append(stored, h.ID)
		}
		slices.Sort(stored)
		if !slices.Equal(slices.Sorted(slices.Values(ids)), stored) {
			return fmt.Errorf("%w: the order has to name every upstream once", ErrInvalid)
		}
		for i, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE upstream SET position = ? WHERE id = ?`, i, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// changeUpstreams runs f in a transaction with the upstreams stored, then hands the new ones on.
func (c *Conf) changeUpstreams(
	ctx context.Context, what string, f func(ctx context.Context, tx *sql.Tx, have []Upstream) error,
) error {
	var all []Upstream
	return c.change(ctx, what, func(ctx context.Context, tx *sql.Tx) error {
		have, err := readUpstreams(ctx, tx)
		if err != nil {
			return err
		}
		if err := f(ctx, tx, have); err != nil {
			return err
		}
		all, err = readUpstreams(ctx, tx)
		return err
	}, func() { c.opt.OnUpstreams(resolvers(all)) })
}

func resolvers(us []Upstream) []dnsproxy.Upstream {
	out := make([]dnsproxy.Upstream, 0, len(us))
	for _, u := range us {
		out = append(out, u.Upstream)
	}
	return out
}

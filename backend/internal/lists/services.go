package lists

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"github.com/trick77/homeguard/internal/services"
)

// readServices returns what every policy blocks, by policy. A service this version does not know is left out.
func readServices(ctx context.Context, db querier) (map[int64]services.Choice, error) {
	out := make(map[int64]services.Choice)
	err := eachRow(ctx, db, `SELECT policy_id, service FROM policy_service ORDER BY policy_id, service`,
		func(rows *sql.Rows) error {
			var s policyService
			if err := rows.Scan(&s.policy, &s.service); err != nil {
				return err
			}
			if services.Known(s.service) {
				c := out[s.policy]
				c.Blocked = append(c.Blocked, s.service)
				out[s.policy] = c
			}
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("read the policies' services: %w", err)
	}
	err = eachRow(ctx, db, `SELECT policy_id, weekday, from_min, to_min FROM policy_free_time
		ORDER BY policy_id, weekday, from_min`,
		func(rows *sql.Rows) error {
			var f policyFreeTime
			if err := rows.Scan(&f.policy, &f.weekday, &f.from, &f.to); err != nil {
				return err
			}
			c := out[f.policy]
			c.Free = append(c.Free, services.FreeTime{Weekday: f.weekday, From: f.from, To: f.to})
			out[f.policy] = c
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("read the policies' free times: %w", err)
	}
	return out, nil
}

func eachRow(ctx context.Context, db querier, query string, scan func(*sql.Rows) error) error {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// SetPolicyServices replaces the services a policy blocks and the times it lets them through; a nil one stays as it is.
// ErrInvalid for an unknown service and for free times that overlap.
func (m *Manager) SetPolicyServices(ctx context.Context, id int64, blocked []string, free services.Schedule) error {
	if err := CheckServices(blocked, free); err != nil {
		return err
	}
	return m.change(ctx, "set policy services", func(ctx context.Context, tx *sql.Tx) error {
		if err := needPolicy(ctx, tx, id); err != nil {
			return err
		}
		return writeServices(ctx, tx, id, blocked, free)
	})
}

// CheckServices returns an ErrInvalid for what SetPolicyServices refuses.
func CheckServices(blocked []string, free services.Schedule) error {
	for _, id := range blocked {
		if !services.Known(id) {
			return fmt.Errorf("%w: unknown service", ErrInvalid)
		}
	}
	if err := free.Check(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// writeServices replaces what is not nil of a policy.
func writeServices(ctx context.Context, tx *sql.Tx, policy int64, blocked []string, free services.Schedule) error {
	if blocked != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM policy_service WHERE policy_id = ?`, policy); err != nil {
			return err
		}
		sorted := slices.Sorted(slices.Values(blocked))
		for _, s := range slices.Compact(sorted) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO policy_service (policy_id, service) VALUES (?, ?)`, policy, s); err != nil {
				return err
			}
		}
	}
	if free == nil {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM policy_free_time WHERE policy_id = ?`, policy); err != nil {
		return err
	}
	for _, f := range free {
		if _, err := tx.ExecContext(ctx, `INSERT INTO policy_free_time (policy_id, weekday, from_min, to_min)
			VALUES (?, ?, ?, ?)`, policy, f.Weekday, int(f.From), int(f.To)); err != nil {
			return err
		}
	}
	return nil
}

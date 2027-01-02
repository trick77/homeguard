// Package ownrule answers from the database what the owner's own domains say about a name that a list blocked earlier:
// the filter goes by the client's policy, here a stored device is asked for.
package ownrule

import (
	"context"
	"database/sql"
	"strings"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/store"
)

// AllowsBlocked reports whether the filter would by now let a device have a normalized name that a list blocked by rule.
// An alias, blocked for what it led to, passes with an allow for either.
func AllowsBlocked(ctx context.Context, tx *sql.Tx, device *int64, name, rule string) (bool, error) {
	allowed, err := Allows(ctx, tx, device, name)
	if err != nil || allowed || strings.HasSuffix("."+name, "."+rule) {
		return allowed, err
	}
	return Allows(ctx, tx, device, rule)
}

// Allows reports whether the owner's rules allow a device a normalized name, in the order of filter.Match: an allow of
// the device's policy, then a block of it, then an allow for every policy. A device of nil has the default policy.
func Allows(ctx context.Context, tx *sql.Tx, device *int64, name string) (allowed bool, err error) {
	// substr, not LIKE: an underscore in a name would match any character.
	err = tx.QueryRowContext(ctx, `WITH covering AS (
			SELECT policy_id, action FROM rule
			WHERE substr('.' || ?1, -length(domain) - 1) = '.' || domain
			AND (policy_id IS NULL OR policy_id = coalesce((SELECT policy_id FROM device WHERE id = ?2), ?3)))
		SELECT EXISTS (SELECT 1 FROM covering WHERE action = ?4 AND (policy_id IS NOT NULL
			OR NOT EXISTS (SELECT 1 FROM covering WHERE policy_id IS NOT NULL AND action = ?5)))`,
		name, device, filter.DefaultPolicy, store.ActionAllow, store.ActionBlock).Scan(&allowed)
	return allowed, err
}

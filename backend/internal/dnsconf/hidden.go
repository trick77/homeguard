package dnsconf

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/filter"
)

const (
	keyHiddenNames = "statistics_hidden" // a JSON array: a name asked for may hold a comma
	maxHidden      = 100
)

// HiddenNames returns the names left out of the most asked ones, sorted, never nil. Each stands for everything below it
// too. They are only not shown there: every query still counts and is logged.
func (c *Conf) HiddenNames(ctx context.Context) ([]string, error) { return readHidden(ctx, c.opt.DB) }

func readHidden(ctx context.Context, db querier) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT value FROM setting WHERE key = ?`, keyHiddenNames)
	if err != nil {
		return nil, fmt.Errorf("read hidden names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, fmt.Errorf("read hidden names: %w", err)
		}
		if err := json.Unmarshal([]byte(value), &out); err != nil {
			return nil, fmt.Errorf("read hidden names: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read hidden names: %w", err)
	}
	return out, nil
}

// HideName adds a name to the hidden ones; one that is there already changes nothing.
func (c *Conf) HideName(ctx context.Context, name string) error {
	return c.changeHidden(ctx, func(have []string) ([]string, error) { return withHidden(have, name) })
}

// ShowName takes a name off the hidden ones, ErrNotFound when it is not among them.
func (c *Conf) ShowName(ctx context.Context, name string) error {
	name = filter.Normalize(strings.TrimSpace(name))
	return c.changeHidden(ctx, func(have []string) ([]string, error) {
		i := slices.Index(have, name)
		if i < 0 {
			return nil, ErrNotFound
		}
		return slices.Delete(have, i, i+1), nil
	})
}

func (c *Conf) changeHidden(ctx context.Context, f func(have []string) ([]string, error)) error {
	return c.change(ctx, "change hidden names", func(ctx context.Context, tx *sql.Tx) error {
		have, err := readHidden(ctx, tx)
		if err != nil {
			return err
		}
		if have, err = f(have); err != nil {
			return err
		}
		return storeHidden(ctx, tx, have)
	}, func() {})
}

func storeHidden(ctx context.Context, tx *sql.Tx, names []string) error {
	if names == nil {
		names = []string{}
	}
	value, err := json.Marshal(names)
	if err != nil {
		return fmt.Errorf("store hidden names: %w", err)
	}
	return setSetting(ctx, tx, keyHiddenNames, string(value))
}

// recordable reports whether a normalized name is written the way the statistics record one: whatever a device can ask
// for, a service's name with an escaped space too, unlike filter.ValidName. A leading * is refused, since it would hide
// nothing: the domain itself stands for all below it.
func recordable(name string) bool {
	if name == "" || strings.HasPrefix(name, "*.") {
		return false
	}
	wire := make([]byte, 256)
	n, err := dns.PackDomainName(dns.Fqdn(name), wire, 0, nil, false)
	if err != nil {
		return false
	}
	back, _, err := dns.UnpackDomainName(wire[:n], 0)
	return err == nil && filter.Normalize(back) == name
}

// withHidden returns have with name in its place.
func withHidden(have []string, name string) ([]string, error) {
	n := filter.Normalize(strings.TrimSpace(name))
	if !recordable(n) {
		return nil, fmt.Errorf("%w: %q is not a name", ErrInvalid, name)
	}
	i, there := slices.BinarySearch(have, n)
	if there {
		return have, nil
	}
	if len(have) >= maxHidden {
		return nil, fmt.Errorf("%w: at most %d hidden names", ErrInvalid, maxHidden)
	}
	return slices.Insert(have, i, n), nil
}

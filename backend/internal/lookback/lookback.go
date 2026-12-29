// Package lookback finds names that devices asked for before a threat list knew them, each time the threat lists or the
// rules changed, and has incidents opened for them. It is the one source of incidents that also reads the query log,
// best effort: what the log dropped or no longer keeps is not found (owner's decision).
package lookback

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/incident"
)

// pageSize bounds one read: the names are matched and the incidents opened with no cursor open.
const pageSize = 5000

// Options configures a Runner.
type Options struct {
	DB *sql.DB
	// Match decides about a name for a policy.
	Match func(policy int64, name string) filter.Verdict
	// Open opens the incidents for the finds of one device and returns how many are new.
	Open func(ctx context.Context, deviceID int64, finds []incident.Earlier) (int, error)
	Log  *slog.Logger
	// Done is called after every run, also after one that failed. May be nil.
	Done func()
}

// Runner looks back, one run at a time.
type Runner struct {
	opt  Options
	wake chan struct{}
	page int
}

// New returns a Runner that does nothing until Run.
func New(o Options) *Runner {
	if o.Done == nil {
		o.Done = func() {}
	}
	return &Runner{opt: o, wake: make(chan struct{}, 1), page: pageSize}
}

// Wake asks for a run and returns at once. However often it is called during one, one more follows.
func (r *Runner) Wake() {
	select {
	case r.wake <- struct{}{}:
	default: // a run that has not started yet sees this change too
	}
}

// Run looks back after every Wake until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		}
		start := time.Now()
		c, err := r.look(ctx)
		if err != nil && ctx.Err() == nil {
			r.opt.Log.Error("looking back at earlier lookups failed", logging.Err(err))
		}
		if err == nil {
			r.opt.Log.Info("looked back at earlier lookups", "candidates", c.candidates, "finds", c.finds,
				"opened", c.opened, "duration", time.Since(start))
		}
		r.opt.Done()
	}
}

// counts is what a run came across.
type counts struct{ candidates, finds, opened int }

// look goes device by device: the query log has an index for that, none for its names.
func (r *Runner) look(ctx context.Context) (c counts, err error) {
	devices, err := r.devices(ctx)
	if err != nil {
		return c, err
	}
	for _, d := range devices {
		var finds []incident.Earlier
		// The log first: of two finds asked for at the same time the first counts, and only the log has the full name.
		for _, query := range []string{logPage, profilePage} {
			n, found, err := r.search(ctx, d, query)
			if err != nil {
				return c, err
			}
			c.candidates += n
			finds = append(finds, found...)
		}
		if len(finds) == 0 {
			continue
		}
		c.finds += len(finds)
		n, err := r.opt.Open(ctx, d.id, finds)
		if err != nil {
			return c, err
		}
		c.opened += n
	}
	return c, nil
}

func (r *Runner) devices(ctx context.Context) ([]device, error) {
	rows, err := r.opt.DB.QueryContext(ctx, `SELECT id, coalesce(policy_id, ?) FROM device ORDER BY id`,
		filter.DefaultPolicy)
	if err != nil {
		return nil, fmt.Errorf("read devices: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []device
	for rows.Next() {
		var d device
		if err := rows.Scan(&d.id, &d.policy); err != nil {
			return nil, fmt.Errorf("read devices: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read devices: %w", err)
	}
	return out, nil
}

// A page is the next names of device ?1 after ?2, at most ?3, each with when it was last asked for.
const (
	profilePage = `SELECT domain, last_seen FROM device_domain WHERE device_id = ?1 AND domain > ?2
		ORDER BY domain LIMIT ?3`
	// Only what was resolved by the usual way, a pause included.
	logPage = `SELECT name, max(ts) FROM query WHERE device_id = ?1 AND name > ?2
		AND result = 'allowed' AND note IN ('', 'paused') GROUP BY name ORDER BY name LIMIT ?3`
)

// search returns how many names the pages of query hold for d, and those a threat list knows by now.
func (r *Runner) search(ctx context.Context, d device, query string) (candidates int, finds []incident.Earlier, err error) {
	for after := ""; ; {
		names, err := r.read(ctx, d.id, query, after)
		if err != nil {
			return 0, nil, fmt.Errorf("read earlier lookups: %w", err)
		}
		candidates += len(names)
		for _, a := range names {
			v := r.opt.Match(d.policy, a.name)
			if !v.Blocked || v.Class != filter.Threat {
				continue
			}
			indicator := v.Rule
			if indicator == "" {
				indicator = a.name
			}
			finds = append(finds, incident.Earlier{
				Indicator: indicator, Name: a.name, ListID: v.ListID, AskedAt: time.UnixMilli(a.at),
			})
		}
		if len(names) < r.page {
			return candidates, finds, nil
		}
		after = names[len(names)-1].name
	}
}

func (r *Runner) read(ctx context.Context, deviceID int64, query, after string) ([]asked, error) {
	rows, err := r.opt.DB.QueryContext(ctx, query, deviceID, after, r.page)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []asked
	for rows.Next() {
		var a asked
		if err := rows.Scan(&a.name, &a.at); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

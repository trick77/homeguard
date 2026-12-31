// Package stats keeps the DNS proxy's counters per hour in stat_hour, and reads that table for the statistics page. What
// the answers themselves tell (types, codes, times, names, blocks) the query log counts into the same table. For the
// charts of 24 hours both also count per 10 minutes, in stat_slot.
package stats

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/store"
)

const (
	defaultEvery = time.Minute
	// maxLimited clients get a row of their own per write: a flood of made-up addresses must not fill the table.
	maxLimited = 20
	// shutdownGrace is what the last write gets once ctx ended.
	shutdownGrace = 5 * time.Second
)

// Options configures a Collector.
type Options struct {
	DB    *sql.DB
	Take  func() dnsproxy.Counters // what was counted since its last call
	Now   func() time.Time         // default time.Now
	Log   *slog.Logger
	Every time.Duration // between two writes, default a minute
}

// Collector writes the DNS proxy's counters to the database.
type Collector struct {
	opt   Options
	grace time.Duration

	// Run's own: taken but not written yet. More than one take only after a failed write.
	pending map[counter]int64
	limited map[string]int64 // by address, "" for the rest; at most maxLimited addresses after a take
}

// counter is a row of stat_hour without its hour.
type counter struct{ kind, key string }

// New returns a Collector. Nothing is taken until Run.
func New(o Options) *Collector {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Every <= 0 {
		o.Every = defaultEvery
	}
	return &Collector{
		opt: o, grace: shutdownGrace, pending: make(map[counter]int64), limited: make(map[string]int64),
	}
}

// Run writes what Take returns every o.Every and once more when ctx ends, then returns. Call it once.
func (c *Collector) Run(ctx context.Context) {
	// Writes outlive ctx by the grace period: the counters are already taken, nobody else has them.
	wctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(c.grace, cancel) })
	defer stop()

	tick := time.NewTicker(c.opt.Every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			c.write(wctx)
			return
		case <-tick.C:
			c.write(wctx)
		}
	}
}

// write takes the counters and adds them to the current hour. What cannot be written stays for the next write, and then
// counts in that one's hour.
func (c *Collector) write(ctx context.Context) {
	c.take()
	if len(c.pending) == 0 && len(c.limited) == 0 {
		return
	}
	if err := c.store(ctx, c.opt.Now()); err != nil {
		c.opt.Log.Warn("writing the statistics failed", "err", err)
		return
	}
	clear(c.pending)
	clear(c.limited)
}

// take adds what was counted since the last call to what is pending.
func (c *Collector) take() {
	taken := c.opt.Take()
	add := func(kind, key string, n uint64) {
		if n > 0 {
			c.pending[counter{kind, key}] += int64(n) //nolint:gosec // a count of queries, far below the limit
		}
	}
	for _, u := range taken.Upstreams {
		name := store.RoutedKey(u.Route, u.Upstream)
		add(store.StatUpstreamQueries, name, u.Queries)
		add(store.StatUpstreamFailed, name, u.Failed)
		for ms, n := range u.Millis {
			add(store.StatUpstreamTime, name+"\t"+strconv.FormatInt(store.TimeClass(int64(ms)), 10), n)
		}
	}
	for addr, n := range taken.Limited {
		if n == 0 {
			continue
		}
		key := ""
		if addr.IsValid() {
			key = addr.String()
		}
		c.limited[key] += int64(n) //nolint:gosec // a count of queries, far below the limit
	}
	c.foldLimited()
}

// foldLimited moves all but the most frequent addresses to the rest.
func (c *Collector) foldLimited() {
	addrs := make([]string, 0, len(c.limited))
	for addr := range c.limited {
		if addr != "" {
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) <= maxLimited {
		return
	}
	slices.SortFunc(addrs, func(a, b string) int {
		return cmp.Or(cmp.Compare(c.limited[b], c.limited[a]), cmp.Compare(a, b))
	})
	for _, addr := range addrs[maxLimited:] {
		c.limited[""] += c.limited[addr]
		delete(c.limited, addr)
	}
}

// store adds everything pending to the hour of now, and what the rate limit dropped to its slot too, all or nothing.
func (c *Collector) store(ctx context.Context, now time.Time) error {
	tx, err := c.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO stat_hour (hour, kind, key, count) VALUES (?, ?, ?, ?)
		ON CONFLICT (kind, hour, key) DO UPDATE SET count = count + excluded.count`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()

	hour := now.Truncate(time.Hour).UnixMilli()
	for k, n := range c.pending {
		if _, err := stmt.ExecContext(ctx, hour, k.kind, k.key, n); err != nil {
			return fmt.Errorf("count %s: %w", k.kind, err)
		}
	}
	var limited int64
	for addr, n := range c.limited {
		if _, err := stmt.ExecContext(ctx, hour, store.StatLimited, addr, n); err != nil {
			return fmt.Errorf("count %s: %w", store.StatLimited, err)
		}
		limited += n
	}
	if limited > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO stat_slot (slot, kind, key, count) VALUES (?, ?, '', ?)
			ON CONFLICT (slot, kind, key) DO UPDATE SET count = count + excluded.count`,
			now.Truncate(store.Slot).UnixMilli(), store.SlotLimited, limited); err != nil {
			return fmt.Errorf("count slot: %w", err)
		}
	}
	return tx.Commit()
}

// Package silent finds devices that are online but do not ask homeguard for names: they use another resolver or none, and
// escape detection. It only shows them, nothing here opens an incident or notifies.
package silent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/neigh"
)

const (
	lookEvery = 5 * time.Minute
	// silentAfter is how long somebody has to be around without a question.
	silentAfter = 24 * time.Hour
	// shownFor is how long somebody stays listed that is no longer online: many sleep for hours.
	shownFor = 24 * time.Hour
	// keepFor is how long somebody is remembered that is not seen.
	keepFor = 7 * 24 * time.Hour
	// maxGap is how long nobody may have looked: whoever was around then may have asked, unnoticed.
	maxGap = time.Hour

	// KeyLooked is the key in the table setting of when a Watcher looked last, in unix milliseconds.
	KeyLooked = "neighbours_looked_at"
)

// ErrNotFound is a MAC that nobody online had lately.
var ErrNotFound = errors.New("no such neighbour")

// Options configures a Watcher.
type Options struct {
	DB *sql.DB
	// Neighbours is neigh.List.
	Neighbours func() ([]neigh.Neighbour, error)
	// Own returns the MACs of the host itself, spelled as those of Neighbours.
	Own func() ([]string, error)
	// PTR is the reverse lookup of the home network's own names; ok is false for no name.
	PTR func(ctx context.Context, ip netip.Addr) (name string, ok bool, err error)
	Log *slog.Logger
	Now func() time.Time // nil for time.Now
}

// Watcher knows who is online and does not ask. Safe for concurrent use.
type Watcher struct {
	opt Options
}

// New returns a Watcher that looks at nothing until Run.
func New(o Options) *Watcher {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Watcher{opt: o}
}

// Run looks who is online until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	failed := false
	for {
		err := w.look(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !failed { // once, a host that denies the access does so every time
			w.opt.Log.Warn("looking for devices that do not ask failed", logging.Err(err))
		}
		failed = err != nil
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (w *Watcher) look(ctx context.Context) error {
	now := w.opt.Now()
	online, err := w.online(ctx, now)
	if err != nil {
		return err
	}
	if err := w.store(ctx, online, now); err != nil {
		return fmt.Errorf("store who is online: %w", err)
	}
	return w.nameThem(ctx, online)
}

// Interfaces returns the indexes of those the home network is behind: somebody asks from there. The others lead to the
// provider, where nobody should.
func (w *Watcher) Interfaces(ctx context.Context) ([]int, error) {
	_, _, home, err := w.home(ctx, w.opt.Now())
	return slices.Sorted(maps.Keys(home)), err
}

// home returns the neighbour table, the host's own MACs in it, and the interfaces the home network is behind.
func (w *Watcher) home(ctx context.Context, now time.Time) (
	neighbours []neigh.Neighbour, skip map[string]bool, home map[int]bool, err error,
) {
	neighbours, err = w.opt.Neighbours()
	if err != nil {
		return nil, nil, nil, err
	}
	own, err := w.opt.Own()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read the host's own MACs: %w", err)
	}
	skip = map[string]bool{}
	for _, mac := range own {
		skip[mac] = true
	}
	asking, err := w.asking(ctx, now)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read who asks: %w", err)
	}
	home = map[int]bool{}
	for _, n := range neighbours {
		if asking[n.MAC] && !skip[n.MAC] {
			home[n.Interface] = true
		}
	}
	return neighbours, skip, home, nil
}

// online returns the last address of everybody online in the home network, by MAC.
func (w *Watcher) online(ctx context.Context, now time.Time) (map[string]netip.Addr, error) {
	neighbours, skip, home, err := w.home(ctx, now)
	if err != nil {
		return nil, err
	}
	out := map[string]netip.Addr{}
	for _, n := range neighbours {
		if !n.Online || !home[n.Interface] || skip[n.MAC] {
			continue
		}
		// The lowest one, as the order of the table says nothing. That is an IPv4 one if there is any.
		if had, ok := out[n.MAC]; !ok || n.IP.Less(had) {
			out[n.MAC] = n.IP
		}
	}
	return out, nil
}

// asking returns the MACs that asked lately.
func (w *Watcher) asking(ctx context.Context, now time.Time) (map[string]bool, error) {
	rows, err := w.opt.DB.QueryContext(ctx, `SELECT mac FROM device_mac WHERE last_seen >= ?`,
		now.Add(-silentAfter).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	macs := map[string]bool{}
	for rows.Next() {
		var mac string
		if err := rows.Scan(&mac); err != nil {
			return nil, err
		}
		macs[mac] = true
	}
	return macs, rows.Err()
}

func (w *Watcher) store(ctx context.Context, online map[string]netip.Addr, now time.Time) error {
	tx, err := w.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Not the latest last_seen: a look at an empty home is a look too.
	var last int64
	err = tx.QueryRowContext(ctx, `SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?`, KeyLooked).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Abs: a clock that was set back is a gap as well, and nobody was seen in the future.
	if now.Sub(time.UnixMilli(last)).Abs() > maxGap {
		if _, err := tx.ExecContext(ctx, `UPDATE neighbour SET first_seen = ?1, last_seen = min(last_seen, ?1)`,
			now.UnixMilli()); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, CAST(? AS TEXT))
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, KeyLooked, now.UnixMilli()); err != nil {
		return err
	}
	for mac, ip := range online {
		// Whoever comes back after so long that it was no longer shown begins anew.
		if _, err := tx.ExecContext(ctx, `INSERT INTO neighbour (mac, ip, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)
			ON CONFLICT (mac) DO UPDATE SET ip = excluded.ip, last_seen = excluded.last_seen,
				first_seen = iif(excluded.last_seen - last_seen > ?4, excluded.first_seen, first_seen)`,
			mac, ip.String(), now.UnixMilli(), shownFor.Milliseconds()); err != nil {
			return err
		}
	}
	// What the owner said stays: a printer may be off for a holiday.
	if _, err := tx.ExecContext(ctx, `DELETE FROM neighbour WHERE last_seen < ? AND expected = 0`,
		now.Add(-keepFor).UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

// nameThem looks up what the network calls those online who do not ask. Whoever asks has a name as a device, and the
// address of one that left may be somebody else's by now.
func (w *Watcher) nameThem(ctx context.Context, online map[string]netip.Addr) error {
	ds, err := w.List(ctx)
	if err != nil {
		return err
	}
	for _, d := range ds {
		ip, ok := online[d.MAC]
		if !ok {
			continue
		}
		name, _, err := w.opt.PTR(ctx, ip)
		if err != nil {
			continue // no answer: the name it had stays
		}
		if _, err := w.opt.DB.ExecContext(ctx, `UPDATE neighbour SET name = ?1 WHERE mac = ?2 AND name <> ?1`,
			name, d.MAC); err != nil {
			return fmt.Errorf("store the name of a silent device: %w", err)
		}
	}
	return nil
}

// List returns who was online lately, for long enough, and did not ask in that time. Those the owner expects come last.
func (w *Watcher) List(ctx context.Context) ([]Device, error) {
	// asked is the device's: a laptop on the cable may still ask by Wi-Fi.
	rows, err := w.opt.DB.QueryContext(ctx, `SELECT mac, ip, name, asked, first_seen, last_seen, expected FROM (
			SELECT n.mac, n.ip, coalesce(nullif(d.name, ''), n.name) AS name,
				max(coalesce(m.last_seen, 0), coalesce(d.last_seen, 0)) AS asked, n.first_seen, n.last_seen, n.expected
			FROM neighbour n LEFT JOIN device_mac m ON m.mac = n.mac LEFT JOIN device d ON d.id = m.device_id)
		WHERE last_seen - max(first_seen, asked) >= ? AND last_seen >= ?
		ORDER BY expected, mac`, silentAfter.Milliseconds(), w.opt.Now().Add(-shownFor).UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("read who does not ask: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Device
	for rows.Next() {
		var (
			d                  Device
			asked, first, last int64
		)
		if err := rows.Scan(&d.MAC, &d.IP, &d.Name, &asked, &first, &last, &d.Expected); err != nil {
			return nil, fmt.Errorf("read who does not ask: %w", err)
		}
		if asked > 0 {
			d.AskedAt = time.UnixMilli(asked)
		}
		d.FirstSeen, d.LastSeen = time.UnixMilli(first), time.UnixMilli(last)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read who does not ask: %w", err)
	}
	return out, nil
}

// SetExpected notes whether the owner expects a MAC not to ask.
func (w *Watcher) SetExpected(ctx context.Context, mac string, expected bool) error {
	res, err := w.opt.DB.ExecContext(ctx, `UPDATE neighbour SET expected = ? WHERE mac = ?`, expected, mac)
	if err != nil {
		return fmt.Errorf("store whether a device need not ask: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("store whether a device need not ask: %w", err)
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

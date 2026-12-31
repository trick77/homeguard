package device

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"
)

// Why a device is suggested to be another one, device.same_as_why.
const (
	whyName    = "name"
	whyAddress = "address"
	whyLookups = "lookups"
)

const (
	alikeFirst = 10 * time.Minute
	alikeEvery = 30 * time.Minute
	alikeSpan  = 24 * time.Hour
	// togetherFor is how far apart two lookups of a name may be. A device with several addresses asks from two of them at
	// once, or turns to the other one for the next name.
	togetherFor = 2 * time.Second
	// The weights of the names two devices looked up together have to add up to alikePoints, and to alikeLead times those
	// of the next device. Measured on a home's log, AGENTS.md has the figures.
	alikePoints = 20
	alikeNames  = 8
	alikeLead   = 2
	// maxAlikeNames bounds the memory. Names beyond it count for nobody.
	maxAlikeNames = 100_000
)

// RunAlike looks for devices without a MAC that behave like a known one, until ctx ends.
func (d *Devices) RunAlike(ctx context.Context) {
	timer := time.NewTimer(alikeFirst)
	defer timer.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		timer.Reset(alikeEvery)
		now := time.Now()
		if err := d.alike(ctx, last, now); err != nil {
			if ctx.Err() == nil {
				d.opt.Log.Warn("comparing what devices look up failed", logging.Err(err))
			}
			continue
		}
		last = now
	}
}

// alike suggests for each device without a MAC that asked since last which known one it is: the one that looks up the
// same rare names at the same moment. That both know the same names says little, the devices of one maker all do. It only
// ever suggests: a device chooses what it asks for, and a merge cannot be undone.
func (d *Devices) alike(ctx context.Context, last, now time.Time) error {
	nameless, err := d.nameless(ctx, last, now)
	if err != nil {
		return fmt.Errorf("read the devices without a MAC: %w", err)
	}
	if len(nameless) == 0 {
		return nil
	}
	c, err := d.compare(ctx, nameless, now)
	if err != nil {
		return fmt.Errorf("read the query log: %w", err)
	}
	for id := range nameless {
		if other := c.best(id); other != 0 {
			if err := d.suggest(ctx, id, other); err != nil {
				return fmt.Errorf("suggest a device: %w", err)
			}
		}
	}
	return nil
}

// undecidedSQL is a device, d, without a MAC that nothing is suggested for and the owner said nothing about.
const undecidedSQL = `d.same_as IS NULL AND d.same_as_off = 0 AND d.name_owner = 0
	AND NOT EXISTS (SELECT 1 FROM device_mac m WHERE m.device_id = d.id)`

func (d *Devices) nameless(ctx context.Context, last, now time.Time) (map[int64]bool, error) {
	since := now.Add(-alikeSpan)
	if lagging := last.Add(-stampEvery); lagging.After(since) {
		since = lagging
	}
	return d.idSet(ctx, `SELECT d.id FROM device d WHERE d.last_seen >= ? AND `+undecidedSQL, since.UnixMilli())
}

func (d *Devices) idSet(ctx context.Context, query string, args ...any) (map[int64]bool, error) {
	rows, err := d.opt.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	ids := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	return ids, rows.Err()
}

// comparison is who looked up what together.
type comparison struct {
	nameless, known map[int64]bool
	names           map[string]map[int64]*lookups // by who looked the name up
	active          map[int64]bool                // the known devices that asked at all
}

// lookups are those of one name by one device. What follows within togetherFor is the same one: A and AAAA come at once.
type lookups struct {
	last  int64 // unix ms
	count int
	// with is how many of a nameless device's lookups each known one had at the same moment.
	with map[int64]*matches
}

type matches struct {
	count int
	last  int // the latest lookup counted, as lookups.count had it
}

// mostly reports whether more than half of the lookups had the known device's at the same moment. Two speakers of one
// model ask for the same few names all day: sooner or later each of them coincides once.
func (l *lookups) mostly(known int64) bool {
	m := l.with[known]
	return m != nil && 2*m.count > l.count
}

// compare reads the query log once, in the order of time.
func (d *Devices) compare(ctx context.Context, nameless map[int64]bool, now time.Time) (*comparison, error) {
	known, err := d.idSet(ctx, `SELECT DISTINCT device_id FROM device_mac`)
	if err != nil {
		return nil, err
	}
	c := &comparison{
		nameless: nameless, known: known, names: map[string]map[int64]*lookups{}, active: map[int64]bool{},
	}
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT ts, device_id, name FROM query
		WHERE ts >= ? AND ts <= ? AND device_id IS NOT NULL ORDER BY ts`,
		now.Add(-alikeSpan).UnixMilli(), now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			ts, id int64
			name   string
		)
		if err := rows.Scan(&ts, &id, &name); err != nil {
			return nil, err
		}
		c.add(ts, id, name)
	}
	return c, rows.Err()
}

func (c *comparison) add(ts, id int64, name string) {
	if !c.nameless[id] && !c.known[id] {
		return
	}
	by := c.names[name]
	if by == nil {
		if len(c.names) >= maxAlikeNames || !public(name) {
			return
		}
		by = map[int64]*lookups{}
		c.names[name] = by
	}
	if c.known[id] {
		c.active[id] = true
	}
	own := by[id]
	if own == nil {
		own = &lookups{with: map[int64]*matches{}}
		by[id] = own
	}
	if own.count == 0 || ts-own.last > togetherFor.Milliseconds() {
		own.count++
	}
	own.last = ts
	for other, l := range by {
		if ts-l.last > togetherFor.Milliseconds() || c.known[id] == c.known[other] {
			continue
		}
		if c.known[id] {
			l.match(id)
		} else {
			own.match(other)
		}
	}
}

// match counts the latest lookup as one that known had at the same moment, once.
func (l *lookups) match(known int64) {
	m := l.with[known]
	if m == nil {
		m = &matches{}
		l.with[known] = m
	}
	if m.last != l.count {
		m.count++
		m.last = l.count
	}
}

// best returns the known device a nameless one is most likely to be, 0 when it is not clear.
func (c *comparison) best(id int64) int64 {
	var (
		best        int64
		first, next float64
	)
	points, names := map[int64]float64{}, map[int64]int{}
	for name, by := range c.names {
		l := by[id]
		if l == nil {
			continue
		}
		for known := range l.with {
			if l.mostly(known) {
				points[known] += c.weight(name)
				names[known]++
			}
		}
	}
	for known, p := range points {
		if p > first {
			best, first, next = known, p, first
		} else {
			next = max(next, p)
		}
	}
	if first < alikePoints || first < alikeLead*next || names[best] < alikeNames {
		return 0
	}
	return best
}

// weight is the higher the fewer of the known devices look a name up.
func (c *comparison) weight(name string) float64 {
	askers := 0
	for id := range c.names[name] {
		if c.known[id] {
			askers++
		}
	}
	return math.Log(float64(len(c.active)+1) / (float64(askers) + 0.5))
}

// homeSuffixes end the names of a home's own devices and the reverse ones: what looks up those is no habit of a device.
var homeSuffixes = []string{
	".arpa", ".corp", ".home", ".internal", ".intranet", ".lan", ".local", ".localdomain", ".private", ".fritz.box",
}

func public(name string) bool {
	return strings.Contains(name, ".") &&
		!slices.ContainsFunc(homeSuffixes, func(suffix string) bool { return strings.HasSuffix(name, suffix) })
}

// suggest notes that a device may be the known one other, unless something was decided meanwhile.
func (d *Devices) suggest(ctx context.Context, id, other int64) error {
	d.mu.Lock() // as NotSame
	defer d.mu.Unlock()
	_, err := d.opt.DB.ExecContext(ctx, `UPDATE device AS d SET same_as = ?2, same_as_why = ?3 WHERE d.id = ?1
		AND `+undecidedSQL+` AND EXISTS (SELECT 1 FROM device o WHERE o.id = ?2 AND o.same_as_off = 0
			AND o.same_as IS NOT ?1)`, // asked already, the other way round
		id, other, whyLookups)
	return err
}

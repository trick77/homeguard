// Package seed writes a week of invented query log into a fresh database, so that the behaviour engine knows the
// simulated devices at its first start instead of learning them for seven days.
package seed

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/sim/world"
	"github.com/trick77/homeguard/internal/store"
)

const (
	// pastDays is how many days before today have queries. With today they are the seven the engine learns from.
	pastDays = 6
	// retention is how long the product keeps a query.
	retention = 7 * 24 * time.Hour
	// keyBackfilled is the setting the engine leaves once it has read the query log.
	keyBackfilled = "behaviour_backfilled"

	// stream is the first half of each device's random seed, the second is its index.
	stream = 0x73656564

	maxDurationMS = 40
)

// query is one row of the query log.
type query struct {
	ts         int64 // unix ms
	device     int   // index in world.All
	name       string
	qtype      uint16
	cached     bool
	durationMS int
}

// Write creates the database at dbPath and seeds it. It fails when the file already holds devices or the setting
// behaviour_backfilled (key "behaviour_backfilled" in table setting).
func Write(ctx context.Context, dbPath string, w *world.World, now time.Time) (err error) {
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("seed: close database: %w", cerr)
		}
	}()
	if err := write(ctx, st.DB, w.All(), now); err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	return nil
}

func write(ctx context.Context, db *sql.DB, devices []*world.Device, now time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var used bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device)
		OR EXISTS (SELECT 1 FROM setting WHERE key = ?)`, keyBackfilled).Scan(&used); err != nil {
		return fmt.Errorf("look for earlier data: %w", err)
	}
	if used {
		return errors.New("the database is in use already, a fresh one is needed")
	}

	var all []query
	for i, d := range devices {
		own := history(i, d, now)
		if err := insertDevice(ctx, tx, i, d, own); err != nil {
			return fmt.Errorf("insert device %s: %w", d.Name, err)
		}
		all = append(all, own...)
	}
	// Stable: queries of the same millisecond stay in the order of the devices.
	slices.SortStableFunc(all, byTime)
	if err := insertQueries(ctx, tx, devices, all); err != nil {
		return err
	}
	// The product counts the hours while it logs and never from the log.
	if _, err := tx.ExecContext(ctx, `INSERT INTO query_hour (hour, result, cached, count)
		SELECT ts - ts % ?, result, cached, count(*) FROM query GROUP BY 1, 2, 3`,
		time.Hour.Milliseconds()); err != nil {
		return fmt.Errorf("count hours: %w", err)
	}
	if err := insertStats(ctx, tx, all); err != nil {
		return fmt.Errorf("count statistics: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func byTime(a, b query) int { return cmp.Compare(a.ts, b.ts) }

// deviceID returns the database's id of the device with that index.
func deviceID(index int) int { return index + 1 }

// insertDevice writes a device and its address; queries are its own, in the order of time.
func insertDevice(ctx context.Context, tx *sql.Tx, index int, d *world.Device, queries []query) error {
	first, last := queries[0].ts, queries[len(queries)-1].ts
	if _, err := tx.ExecContext(ctx, `INSERT INTO device (id, name, first_seen, last_seen, queries)
		VALUES (?, ?, ?, ?, ?)`, deviceID(index), d.Name+".lan", first, last, len(queries)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES (?, ?, ?)`,
		d.Addr.String(), deviceID(index), last)
	return err
}

func insertQueries(ctx context.Context, tx *sql.Tx, devices []*world.Device, queries []query) error {
	ins, err := tx.PrepareContext(ctx, `INSERT INTO query
		(ts, device_id, client_ip, name, qtype, result, cached, rcode, answer_ip, duration_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare query: %w", err)
	}
	defer func() { _ = ins.Close() }()
	for _, q := range queries {
		answer := world.Addr4(q.name)
		if q.qtype == dns.TypeAAAA {
			answer = world.Addr6(q.name)
		}
		if _, err := ins.ExecContext(ctx, q.ts, deviceID(q.device), devices[q.device].Addr.String(), q.name,
			int64(q.qtype), store.ResultAllowed, q.cached, dns.RcodeSuccess, answer.String(), q.durationMS); err != nil {
			return fmt.Errorf("insert query: %w", err)
		}
	}
	return nil
}

// insertStats writes the counters the query log keeps in stat_hour. Every seeded query is allowed and none is
// rewritten: there are no blocks, and what the cache did not answer an upstream did.
func insertStats(ctx context.Context, tx *sql.Tx, queries []query) error {
	type statKey struct {
		hour      int64
		kind, key string
	}
	stats := make(map[statKey]int)
	for _, q := range queries {
		hour := q.ts - q.ts%time.Hour.Milliseconds()
		timed := store.StatTimeUpstream
		if q.cached {
			timed = store.StatTimeCache
		}
		stats[statKey{hour, store.StatQtype, strconv.Itoa(int(q.qtype))}]++
		stats[statKey{hour, store.StatRcode, strconv.Itoa(dns.RcodeSuccess)}]++
		stats[statKey{hour, timed, strconv.FormatInt(store.TimeClass(int64(q.durationMS)), 10)}]++
		stats[statKey{hour, store.StatName, q.name}]++
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO stat_hour (hour, kind, key, count) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	for k, n := range stats {
		if _, err := ins.ExecContext(ctx, k.hour, k.kind, k.key, n); err != nil {
			return err
		}
	}
	return nil
}

// history invents the queries of a device from six days before now up to now, in the order of time.
func history(index int, d *world.Device, now time.Time) []query {
	g := &generator{
		r:      rand.New(rand.NewPCG(stream, uint64(index))), //nolint:gosec // reproducible on purpose, no secret
		device: index,
	}
	// Times are random and never regular: calls in a rhythm would be filed as this device's habit.
	least, most, opens := 60, 120, 6
	if d.Quiet {
		least, most, opens = 10, 20, 0
	}
	y, m, today := now.Date()
	var known []string
	for i, names := range introductions(d) {
		day := today - pastDays + i
		from := time.Date(y, m, day, opens, 0, 0, 0, now.Location())
		to := time.Date(y, m, day, 23, 59, 59, 0, now.Location())
		// With the hour gained in autumn the first day may begin before what the product keeps.
		if oldest := now.Add(-retention); from.Before(oldest) {
			from = oldest.Add(time.Millisecond) // ts drops the fraction of a millisecond
		}
		known = append(known, names...)
		for _, name := range names {
			g.ask(name, from, to)
		}
		for range g.between(least, most) - len(names) {
			g.ask(known[g.r.IntN(len(known))], from, to)
		}
	}

	midnight := time.Date(y, m, today, 0, 0, 0, 0, now.Location())
	// In proportion to the hours gone by, but never none: today is the seventh day.
	for range 1 + int(float64(g.between(least, most))*now.Sub(midnight).Hours()/24) {
		g.ask(known[g.r.IntN(len(known))], midnight, now)
	}
	slices.SortStableFunc(g.queries, byTime)
	return g.queries
}

// introductions returns the names a device asks for the first time on each of the past days. A quiet device knows all
// of them from the first day on; any other finds new domains every day, or it would count as quiet.
func introductions(d *world.Device) [pastDays][]string {
	var days [pastDays][]string
	if d.Quiet {
		days[0] = d.Names
		return days
	}
	domains := d.Domains()
	for _, name := range d.Names {
		if domain, ok := behaviour.Registrable(name); ok {
			i := slices.Index(domains, domain) * pastDays / len(domains)
			days[i] = append(days[i], name)
		}
	}
	return days
}

// generator draws the queries of one device.
type generator struct {
	r       *rand.Rand
	device  int
	queries []query
}

// between returns a number from lo to hi, both included.
func (g *generator) between(lo, hi int) int { return lo + g.r.IntN(hi-lo+1) }

// ask adds a query for name at a random time from from to to, both included.
func (g *generator) ask(name string, from, to time.Time) {
	q := query{
		ts:         from.UnixMilli() + g.r.Int64N(to.UnixMilli()-from.UnixMilli()+1),
		device:     g.device,
		name:       name,
		qtype:      dns.TypeA,
		cached:     g.r.IntN(10) < 3,
		durationMS: g.between(1, maxDurationMS),
	}
	if g.r.IntN(10) < 3 {
		q.qtype = dns.TypeAAAA
	}
	g.queries = append(g.queries, q)
}

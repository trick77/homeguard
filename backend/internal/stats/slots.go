package stats

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

// Slot is what was counted in 10 minutes, see store.Slot.
type Slot struct {
	Start                                     time.Time
	Allowed, Cached, AdBlocked, ThreatBlocked int64           // queries; Cached is part of Allowed
	FromCache, FromUpstream                   int64           // answers whose time was measured
	UpstreamClasses                           map[int64]int64 // answers from an upstream by time class but for a route's, nil: none
	UpstreamClass                             int64           // the median of them, 0: none
	Limited                                   int64           // queries the rate limit dropped
	Spread                                    bool            // a counter holds a part of its hour's, when it was is a guess
}

const (
	slotsQuery = `SELECT slot, kind, key, count FROM stat_slot WHERE slot >= ? AND slot < ?`
	// slotHoursQuery reads the hourly counters under the kinds and keys of stat_slot.
	slotHoursQuery = `SELECT hour, kind, key, sum(count) FROM (
			SELECT hour, result AS kind, '' AS key, count FROM query_hour WHERE hour >= ?1 AND hour < ?2
			UNION ALL
			SELECT hour, 'allowed_cached', '', count FROM query_hour
				WHERE hour >= ?1 AND hour < ?2 AND result = 'allowed' AND cached = 1
			UNION ALL
			SELECT hour, kind, CASE kind WHEN 'limited' THEN '' ELSE key END, count FROM stat_hour
				WHERE kind IN ('time_cache', 'time_upstream', 'limited') AND hour >= ?1 AND hour < ?2
		) GROUP BY hour, kind, key`
)

const slotsPerHour = int(time.Hour / store.Slot)

// slotCounts are the counters of one slot.
type slotCounts struct {
	of     map[counter]int64
	spread bool // see Slot.Spread
}

// ReadSlots returns every slot since <= start < until, oldest first, also empty ones. since is truncated to the hour,
// until to the slot. What only the hourly counters know, from before the first slot was counted, is spread evenly over
// the slots of its hour.
func ReadSlots(ctx context.Context, db *sql.DB, since, until time.Time) ([]Slot, error) {
	since, until = since.Truncate(time.Hour), until.Truncate(store.Slot)
	if !since.Before(until) {
		return nil, nil
	}
	// In whole hours: what an hour has beyond until is not to be spread before it.
	hours := int((until.Sub(since) + time.Hour - 1) / time.Hour)
	counts := make([]slotCounts, hours*slotsPerHour)
	for i := range counts {
		counts[i].of = make(map[counter]int64)
	}
	shown := int(until.Sub(since) / store.Slot)
	if err := readSlotCounts(ctx, db, since, counts, shown); err != nil {
		return nil, fmt.Errorf("read slots: %w", err)
	}
	slots := make([]Slot, shown)
	for i := range slots {
		slots[i] = newSlot(since.Add(time.Duration(i)*store.Slot), counts[i])
	}
	return slots, nil
}

// readSlotCounts fills counts, the slots from since on; the hourly counters go to the first shown of them only.
func readSlotCounts(ctx context.Context, db *sql.DB, since time.Time, counts []slotCounts, shown int) error {
	// One view of the tables: a query counted in between would be in an hour, but in none of its slots.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	first := since.UnixMilli()
	end := first + int64(len(counts))*store.Slot.Milliseconds()
	err = eachCount(ctx, tx, slotsQuery, first, end, func(at int64, c counter, n int64) {
		counts[(at-first)/store.Slot.Milliseconds()].of[c] += n
	})
	if err != nil {
		return err
	}

	// The first slot ever counted is among those filled up: counting began in the middle of it.
	var fine sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT min(slot) FROM stat_slot`).Scan(&fine); err != nil {
		return err
	}
	coarse := shown // how many slots are filled up
	if fine.Valid {
		if fine.Int64 < first {
			return nil
		}
		coarse = min(shown, int((fine.Int64-first)/store.Slot.Milliseconds())+1)
	}
	coarseEnd := first + int64(coarse)*store.Slot.Milliseconds()
	return eachCount(ctx, tx, slotHoursQuery, first, coarseEnd, func(hour int64, c counter, n int64) {
		from := int((hour - first) / store.Slot.Milliseconds())
		for _, slot := range counts[from : from+slotsPerHour] {
			n -= slot.of[c]
		}
		if n > 0 {
			spread(counts[from:min(from+slotsPerHour, coarse)], c, n)
		}
	})
}

// spread adds n to the counter c of slots, evenly, and the rest of the division to the earliest.
func spread(slots []slotCounts, c counter, n int64) {
	each, rest := n/int64(len(slots)), n%int64(len(slots))
	for i := range slots {
		add := each
		if int64(i) < rest {
			add++
		}
		if add > 0 {
			slots[i].of[c] += add
			slots[i].spread = true
		}
	}
}

// eachCount hands the rows of a query for a time, a kind, a key and a count to add. Its parameters are the range.
func eachCount(
	ctx context.Context, tx *sql.Tx, query string, since, until int64, add func(at int64, c counter, n int64),
) error {
	rows, err := tx.QueryContext(ctx, query, since, until)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var at, n int64
		var kind, key string
		if err := rows.Scan(&at, &kind, &key, &n); err != nil {
			return err
		}
		add(at, counter{kind, key}, n)
	}
	return rows.Err()
}

func newSlot(start time.Time, counts slotCounts) Slot {
	s := Slot{Start: start, Spread: counts.spread}
	var upstream classes
	for c, n := range counts.of {
		switch c.kind {
		case store.SlotAllowed:
			s.Allowed += n
		case store.SlotAllowedCached:
			s.Cached += n
		case store.SlotAdBlocked:
			s.AdBlocked += n
		case store.SlotThreatBlocked:
			s.ThreatBlocked += n
		case store.SlotLimited:
			s.Limited += n
		case store.SlotTimeCache, store.SlotTimeUpstream:
			route, key := store.SplitRoutedKey(c.key)
			class, ok := number(key)
			if !ok {
				continue
			}
			if c.kind == store.SlotTimeCache {
				s.FromCache += n
				continue
			}
			s.FromUpstream += n
			if route != 0 {
				continue
			}
			if upstream == nil {
				upstream = make(classes)
			}
			upstream[class] += n
		}
	}
	s.UpstreamClasses, s.UpstreamClass = upstream, upstream.percentile(50)
	return s
}

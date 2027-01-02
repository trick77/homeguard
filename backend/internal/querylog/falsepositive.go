package querylog

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"time"

	"github.com/trick77/homeguard/internal/ownrule"
	"github.com/trick77/homeguard/internal/store"
)

// The lists' blocks that still count as such. A note means that something else refused the name.
const (
	stillBlocked = `q.result <> 'allowed' AND q.note = '' AND q.list_id IS NOT NULL AND q.false_positive = 0`
	// The names come from the counters, the devices from their table: a walk over the blocked queries of 30 days takes
	// seconds on a gateway. The second part is for the aliases that led to the domain: r is every rule of a device, one
	// seek each, where DISTINCT would read all its queries.
	blockedGroupsQuery = `WITH RECURSIVE d AS (SELECT id FROM device UNION ALL SELECT NULL),
			n AS MATERIALIZED (SELECT DISTINCT name FROM blocked_hour
				WHERE substr('.' || name, -length(?1) - 1) = '.' || ?1),
			r (id, rule) AS (
				SELECT d.id, (SELECT min(q.rule) FROM query q INDEXED BY query_rule
					WHERE q.device_id IS d.id AND q.rule <> '') FROM d
				UNION ALL SELECT r.id, (SELECT min(q.rule) FROM query q INDEXED BY query_rule
					WHERE q.device_id IS r.id AND q.rule > r.rule AND q.rule <> '') FROM r WHERE r.rule IS NOT NULL)
		SELECT q.device_id, q.name, q.rule FROM n CROSS JOIN d CROSS JOIN query q INDEXED BY query_name
			ON q.device_id IS d.id AND q.name = n.name WHERE ` + stillBlocked + `
		UNION SELECT q.device_id, q.name, q.rule FROM r CROSS JOIN query q INDEXED BY query_rule
			ON q.device_id IS r.id AND q.rule = r.rule
			WHERE substr('.' || r.rule, -length(?1) - 1) = '.' || ?1 AND q.rule <> '' AND ` + stillBlocked
	ofGroup = ` FROM query q INDEXED BY query_name WHERE q.device_id IS ? AND q.name = ? AND q.rule = ? AND ` + stillBlocked
)

// FalsePositive has the statistics count as allowed what lists blocked of a normalized domain, and below it, before the
// owner allowed it; the rule is stored already and counts for the devices of its policy. The queries themselves keep
// their result: the log says what happened. Each is moved once, however often a rule comes and goes. What the log no
// longer has stays as it was counted. Call Log.Sync first, or the latest queries are missed.
func FalsePositive(ctx context.Context, db *sql.DB, domain string, now time.Time) error {
	groups, err := blockedGroups(ctx, db, domain)
	if err != nil {
		return fmt.Errorf("find the queries of a false positive: %w", err)
	}
	// An hour to spare: nothing shows the slots before that, whether or not they are deleted yet.
	slotsFrom := now.Add(-keepSlots - time.Hour).Truncate(time.Hour).UnixMilli()
	for _, g := range groups {
		// One each: the write lock is free in between for the log and the incidents.
		if err := g.correct(ctx, db, slotsFrom); err != nil {
			return fmt.Errorf("correct the statistics: %w", err)
		}
	}
	return nil
}

func blockedGroups(ctx context.Context, db *sql.DB, domain string) ([]blockedGroup, error) {
	rows, err := db.QueryContext(ctx, blockedGroupsQuery, domain)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []blockedGroup
	for rows.Next() {
		var g blockedGroup
		if err := rows.Scan(&g.device, &g.name, &g.rule); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (g blockedGroup) correct(ctx context.Context, db *sql.DB, slotsFrom int64) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after the commit
	allowed, err := ownrule.AllowsBlocked(ctx, tx, g.device, g.name, g.rule)
	if err != nil || !allowed {
		return err
	}
	counts, err := g.counts(ctx, tx, slotsFrom)
	if err != nil {
		return err
	}
	for _, c := range counts {
		if err := g.move(ctx, tx, c, c.slot >= slotsFrom); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE query SET false_positive = 1 WHERE id IN (SELECT q.id`+ofGroup+`)`,
		g.device, g.name, g.rule); err != nil {
		return err
	}
	return tx.Commit()
}

// counts goes by the hour before slotsFrom: 30 days have 4320 slots, and every row is some ten statements.
func (g blockedGroup) counts(ctx context.Context, tx *sql.Tx, slotsFrom int64) ([]blockedCount, error) {
	rows, err := tx.QueryContext(ctx, `SELECT q.ts - q.ts % CASE WHEN q.ts < ? THEN ? ELSE ? END, q.result, q.cached,
		q.list_id, count(*)`+ofGroup+` GROUP BY 1, 2, 3, 4`,
		slotsFrom, time.Hour.Milliseconds(), store.Slot.Milliseconds(), g.device, g.name, g.rule)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []blockedCount
	for rows.Next() {
		var c blockedCount
		if err := rows.Scan(&c.slot, &c.result, &c.cached, &c.list, &c.n); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// move takes c out of every counter that write put it in as blocked, and into those of allowed queries. A counter
// deleted for its age does not come back. slots: c is of one slot, not of an hour.
func (g blockedGroup) move(ctx context.Context, tx *sql.Tx, c blockedCount, slots bool) error {
	hour := c.slot - c.slot%time.Hour.Milliseconds()
	took, err := perHour.take(ctx, tx, c.n, hour, c.result, c.cached)
	if err != nil {
		return err
	}
	if took {
		if _, err := tx.ExecContext(ctx, `INSERT INTO query_hour (hour, result, cached, count) VALUES (?, ?, ?, ?)
			ON CONFLICT (hour, result, cached) DO UPDATE SET count = count + excluded.count`,
			hour, store.ResultAllowed, c.cached, c.n); err != nil {
			return err
		}
	}
	if slots {
		if err := moveSlot(ctx, tx, c); err != nil {
			return err
		}
	}
	kind := store.StatBlocked
	if c.result == store.ResultThreatBlocked {
		kind = store.StatBlockedThreats
	}
	if _, err := perList.take(ctx, tx, c.n, kind, hour, strconv.FormatInt(c.list, 10)); err != nil {
		return err
	}
	if _, err := perName.take(ctx, tx, c.n, hour, g.name, c.result); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_hour SET blocked = max(blocked - ?, 0) WHERE hour = ? AND device_id = ?`,
		c.n, hour, g.device); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE device SET blocked = max(blocked - ?, 0) WHERE id = ?`, c.n, g.device)
	return err
}

func moveSlot(ctx context.Context, tx *sql.Tx, c blockedCount) error {
	// The slots' names for the blocked results are the results.
	took, err := perSlot.take(ctx, tx, c.n, c.slot, c.result)
	if err != nil || !took {
		return err
	}
	kinds := []string{store.SlotAllowed}
	if c.cached {
		kinds = append(kinds, store.SlotAllowedCached)
	}
	for _, k := range kinds {
		if _, err := tx.ExecContext(ctx, `INSERT INTO stat_slot (slot, kind, key, count) VALUES (?, ?, '', ?)
			ON CONFLICT (slot, kind, key) DO UPDATE SET count = count + excluded.count`, c.slot, k, c.n); err != nil {
			return err
		}
	}
	return nil
}

// counter is how a row of a table of counters, by its key, loses a number and is deleted with nothing left.
type counter struct{ subtract, clear string }

const (
	hourKey        = ` WHERE hour = ? AND result = ? AND cached = ?`
	slotCounterKey = ` WHERE slot = ? AND kind = ? AND key = ''`
	statHourKey    = ` WHERE kind = ? AND hour = ? AND key = ?`
	blockedHourKey = ` WHERE hour = ? AND name = ? AND result = ?`
	nothingLeft    = ` AND count <= 0`
)

var (
	perHour = counter{
		`UPDATE query_hour SET count = count - ?` + hourKey, `DELETE FROM query_hour` + hourKey + nothingLeft,
	}
	perSlot = counter{
		`UPDATE stat_slot SET count = count - ?` + slotCounterKey, `DELETE FROM stat_slot` + slotCounterKey + nothingLeft,
	}
	perList = counter{
		`UPDATE stat_hour SET count = count - ?` + statHourKey, `DELETE FROM stat_hour` + statHourKey + nothingLeft,
	}
	perName = counter{
		`UPDATE blocked_hour SET count = count - ?` + blockedHourKey, `DELETE FROM blocked_hour` + blockedHourKey + nothingLeft,
	}
)

// take subtracts n from the row that key names, and deletes one that has nothing left: lists of names and of blocklists
// would show it with 0. false: there was no row.
func (c counter) take(ctx context.Context, tx *sql.Tx, n int64, key ...any) (bool, error) {
	res, err := tx.ExecContext(ctx, c.subtract, append([]any{n}, key...)...)
	if err != nil {
		return false, err
	}
	rows, err := res.RowsAffected()
	if err != nil || rows == 0 {
		return false, err
	}
	_, err = tx.ExecContext(ctx, c.clear, key...)
	return true, err
}

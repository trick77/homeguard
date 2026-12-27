package behaviour

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/store"
)

// SummaryFacts are the figures of one week, stored as JSON and served as they are. Those of the query log lack what it
// dropped, the others are exact.
type SummaryFacts struct {
	Queries           int64 `json:"queries"`
	AdBlocked         int64 `json:"adBlocked"`
	ThreatBlocked     int64 `json:"threatBlocked"`
	IncidentsOpened   int64 `json:"incidentsOpened"`
	IncidentsResolved int64 `json:"incidentsResolved"`
	Signals           int64 `json:"signals"`
	DampedSignals     int64 `json:"dampedSignals"` // of Signals
	NewDevices        int64 `json:"newDevices"`
}

// summaryLoop tells of the last week every Monday at the hour of the digest. A loop of its own: the model writes a part
// of it, and the digest does not wait for that.
func (e *Engine) summaryLoop(ctx, wctx context.Context) {
	e.hourLoop(ctx, e.rearmSummary, "summing up the week failed", e.untilSummary,
		func() error { return e.summarise(ctx, wctx) })
}

// monday returns the start of the local week of t, weeks earlier, and its date as yyyymmdd.
func (e *Engine) monday(t time.Time, weeks int) (time.Time, int) {
	t = t.In(e.opt.Location)
	back := (int(t.Weekday())+6)%7 + 7*weeks
	y, m, d := t.Date()
	return time.Date(y, m, d-back, 0, 0, 0, 0, e.opt.Location), e.date(t, back)
}

// untilSummary returns the time until the next summary, not positive when this week's is due. One missed on Monday is
// made up for, but the very first one waits for a Monday.
func (e *Engine) untilSummary(ctx context.Context) (time.Duration, error) {
	settings, err := e.current(ctx)
	if err != nil {
		return 0, err
	}
	done, err := e.setting(ctx, keySummaryWeek)
	if err != nil {
		return 0, err
	}
	now := e.opt.Now()
	_, monday := e.monday(now, 0)
	weeks := 0
	if done == strconv.Itoa(monday) || done == "" && now.In(e.opt.Location).Weekday() != time.Monday {
		weeks = -1
	}
	start, _ := e.monday(now, weeks)
	y, m, d := start.Date()
	return time.Date(y, m, d, settings.DigestHour, 0, 0, 0, e.opt.Location).Sub(now), nil
}

// summarise stores and sends the summary of the last week. Switched off, or for a week in which nothing at all was
// recorded because homeguard did not run, only the week is ticked off.
func (e *Engine) summarise(ctx, wctx context.Context) error {
	now := e.opt.Now()
	to, monday := e.monday(now, 0)
	from, week := e.monday(now, 1)
	settings, err := e.current(ctx)
	if err != nil {
		return err
	}
	facts, err := e.facts(ctx, from, to)
	if err != nil {
		return fmt.Errorf("read the week's figures: %w", err)
	}
	some := facts != SummaryFacts{}
	text := ""
	if settings.WeeklySummary && some {
		if text = e.paragraph(ctx, facts); ctx.Err() != nil {
			return ctx.Err() // the next start does it, with the paragraph
		}
	}
	raw, err := json.Marshal(facts)
	if err != nil {
		return err
	}
	told := false
	defer func() {
		if told {
			e.wake()
		}
	}()
	e.mu.Lock()
	defer e.mu.Unlock()
	// Read again: the owner may have switched it off while the model wrote.
	if settings, err = e.currentLocked(wctx); err != nil {
		return err
	}
	tell := settings.WeeklySummary && some
	err = e.tx(wctx, "sum up the week", func(tx *sql.Tx) error {
		if tell {
			if _, err := tx.ExecContext(wctx, `INSERT INTO summary (week, facts, text, created_at) VALUES (?, ?, ?, ?)
				ON CONFLICT (week) DO UPDATE SET facts = excluded.facts, text = excluded.text,
				created_at = excluded.created_at`, week, string(raw), text, now.UnixMilli()); err != nil {
				return err
			}
			if _, err := e.opt.Digest(wctx, tx, "Last week on your network", summaryBody(facts, text)); err != nil {
				return err
			}
		}
		return setSetting(wctx, tx, keySummaryWeek, strconv.Itoa(monday))
	})
	told = tell && err == nil
	return err
}

// paragraph is what the model writes to the figures, "" without one.
func (e *Engine) paragraph(ctx context.Context, facts SummaryFacts) string {
	if e.opt.Summarise == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, modelTimeout)
	defer cancel()
	text, err := e.opt.Summarise(ctx, facts)
	if err != nil {
		e.opt.Log.Debug("the week's figures go without a text", logging.Err(err))
		return ""
	}
	return text
}

func (e *Engine) facts(ctx context.Context, from, to time.Time) (SummaryFacts, error) {
	var f SummaryFacts
	err := e.opt.DB.QueryRowContext(ctx, `SELECT
		(SELECT coalesce(sum(count), 0) FROM query_hour WHERE hour >= ?1 AND hour < ?2),
		(SELECT coalesce(sum(count), 0) FROM query_hour WHERE hour >= ?1 AND hour < ?2 AND result = ?3),
		(SELECT coalesce(sum(count), 0) FROM query_hour WHERE hour >= ?1 AND hour < ?2 AND result = ?4),
		(SELECT count(*) FROM incident WHERE first_seen >= ?1 AND first_seen < ?2),
		(SELECT count(*) FROM incident WHERE resolved_at >= ?1 AND resolved_at < ?2 AND state = ?5),
		(SELECT count(*) FROM signal WHERE first_seen >= ?1 AND first_seen < ?2),
		(SELECT count(*) FROM signal WHERE first_seen >= ?1 AND first_seen < ?2 AND damped = 1),
		(SELECT count(*) FROM device WHERE first_seen >= ?1 AND first_seen < ?2)`,
		from.UnixMilli(), to.UnixMilli(), store.ResultAdBlocked, store.ResultThreatBlocked, store.IncidentResolved).
		Scan(&f.Queries, &f.AdBlocked, &f.ThreatBlocked, &f.IncidentsOpened, &f.IncidentsResolved, &f.Signals,
			&f.DampedSignals, &f.NewDevices)
	return f, err
}

func summaryBody(f SummaryFacts, text string) string {
	lines := []string{
		fmt.Sprintf("Recorded lookups: %d", f.Queries),
		fmt.Sprintf("Blocked ads: %d", f.AdBlocked),
		fmt.Sprintf("Blocked threats: %d", f.ThreatBlocked),
		fmt.Sprintf("Incidents: %d opened, %d resolved", f.IncidentsOpened, f.IncidentsResolved),
		fmt.Sprintf("Unusual signals: %d, %d of them rated likely harmless", f.Signals, f.DampedSignals),
		fmt.Sprintf("New devices: %d", f.NewDevices),
	}
	if text != "" {
		lines = append(lines, "", text) // the model saw only the figures, there is no name in it to make harmless
	}
	return strings.Join(lines, "\n")
}

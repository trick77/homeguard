package behaviour

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/store"
)

const (
	// digestRetry is the wait after a digest that failed.
	digestRetry = 15 * time.Minute
	// digestCheck is the longest sleep of the digest loop: a timer knows nothing of a clock that was set.
	digestCheck = time.Hour
)

// toldDigest is a digest that went out, as far as it still has to be stored: without that the next one would tell the
// same again. Kept in memory only, so a restart before a retry succeeds is the one gap left: the signals are then told
// twice.
type toldDigest struct {
	at      time.Time
	day     int     // yyyymmdd
	signals []int64 // their ids
}

// digestLoop sends the digest once a day at the hour set.
func (e *Engine) digestLoop(ctx, wctx context.Context) {
	for ctx.Err() == nil {
		// Before anything new is told.
		err := e.markDigest(wctx)
		var wait time.Duration
		if err == nil {
			wait, err = e.untilDigest(ctx)
		}
		if err == nil && wait <= 0 {
			if err = e.digest(wctx); err == nil {
				continue
			}
		}
		if err != nil {
			if ctx.Err() == nil {
				e.opt.Log.Error("sending the digest of unusual behaviour failed", logging.Err(err))
			}
			wait = digestRetry
		}
		timer := time.NewTimer(min(wait, digestCheck))
		select {
		case <-ctx.Done():
		case <-e.rearm:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// untilDigest returns the time until the next digest, not positive when today's is due.
func (e *Engine) untilDigest(ctx context.Context) (time.Duration, error) {
	settings, err := e.current(ctx)
	if err != nil {
		return 0, err
	}
	done, err := e.setting(ctx, keyDigestDay)
	if err != nil {
		return 0, err
	}
	now := e.opt.Now()
	y, m, d := now.In(e.opt.Location).Date()
	if strconv.Itoa(e.date(now, 0)) == done {
		d++
	}
	return time.Date(y, m, d, settings.DigestHour, 0, 0, 0, e.opt.Location).Sub(now), nil
}

// digest sends today's message about the signals none told of yet.
func (e *Engine) digest(ctx context.Context) error {
	release, err := e.claim(ctx)
	if err != nil {
		return err
	}
	defer release()
	now := e.opt.Now()
	settings, err := e.current(ctx)
	if err != nil {
		return err
	}
	untold, err := e.undigested(ctx, now)
	if err != nil {
		return fmt.Errorf("read signals to tell of: %w", err)
	}
	// The muted ones count as told: the owner wants to hear nothing of them, later neither.
	var told []int64
	loud := slices.DeleteFunc(untold, func(s digestSignal) bool {
		if s.muted {
			told = append(told, s.id)
		}
		return s.muted
	})
	if len(loud) > 0 {
		title, text := digestMessage(loud, now, For(settings.Sensitivity))
		queued, err := e.opt.Digest(ctx, title, text)
		if err != nil {
			return err
		}
		if queued > 0 {
			for _, s := range loud {
				told = append(told, s.id)
			}
		}
	}
	e.unmarked = &toldDigest{at: now, day: e.date(now, 0), signals: told}
	return e.markDigest(ctx)
}

// markDigest stores what the last digest told and its day, unless that is done.
func (e *Engine) markDigest(ctx context.Context) error {
	d := e.unmarked
	if d == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.tx(ctx, "mark digest", func(tx *sql.Tx) error {
		for _, id := range d.signals {
			if _, err := tx.ExecContext(ctx, `UPDATE signal SET digested_at = ? WHERE id = ?`, d.at.UnixMilli(), id); err != nil {
				return err
			}
		}
		return setSetting(ctx, tx, keyDigestDay, strconv.Itoa(d.day))
	}); err != nil {
		return err
	}
	e.unmarked = nil
	return nil
}

func digestMessage(signals []digestSignal, now time.Time, th Thresholds) (title, text string) {
	rank := func(s digestSignal) int {
		if s.youngKnown || !s.registered.IsZero() && Young(s.registered, now, th) {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(signals, func(a, b digestSignal) int { return cmp.Compare(rank(a), rank(b)) })
	lines := make([]string, len(signals))
	for i, s := range signals {
		lines[i] = s.device + ": " + plainReason(s.signal)
	}
	things := "things"
	if len(signals) == 1 {
		things = "thing"
	}
	return fmt.Sprintf("%d unusual %s on your network", len(signals), things), body(lines)
}

// undigested returns the signals no message told of: open ones, and those that joined an incident in silence as long as
// the owner did not resolve it.
func (e *Engine) undigested(ctx context.Context, now time.Time) ([]digestSignal, error) {
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT s.id, s.device_id, s.kind, s.subject, s.detail, s.first_seen, d.name,
		coalesce((SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY last_seen DESC LIMIT 1), ''),
		coalesce(d.muted_until, 0) > ?1, a.registered_at,
		s.subject <> '' AND EXISTS (SELECT 1 FROM signal y WHERE y.kind = ?2 AND y.subject = s.subject
			AND y.state IN (?3, ?4))
		FROM signal s JOIN device d ON d.id = s.device_id LEFT JOIN domain_age a ON a.domain = s.subject
		WHERE s.digested_at IS NULL AND (s.state = ?3 OR s.state = ?4
			AND EXISTS (SELECT 1 FROM incident i WHERE i.id = s.incident_id AND i.state = ?5))
		ORDER BY s.first_seen, s.id`,
		now.UnixMilli(), store.SignalYoungDestination, store.SignalOpen, store.SignalEscalated, store.IncidentOpen)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []digestSignal
	for rows.Next() {
		var (
			s          digestSignal
			name, ip   string
			registered sql.NullInt64
		)
		if err := rows.Scan(&s.id, &s.deviceID, &s.kind, &s.subject, &s.detail, &s.first, &name, &ip, &s.muted,
			&registered, &s.youngKnown); err != nil {
			return nil, err
		}
		s.device = plainDevice(name, ip)
		if registered.Valid {
			s.registered = time.UnixMilli(registered.Int64)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

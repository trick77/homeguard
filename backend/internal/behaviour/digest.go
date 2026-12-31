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
	// digestRetry is the wait after a message that failed.
	digestRetry = 15 * time.Minute
	// digestCheck is the longest sleep of a loop: a timer knows nothing of a clock that was set.
	digestCheck = time.Hour
)

// digestLoop sends the digest once a day at the hour set.
func (e *Engine) digestLoop(ctx, wctx context.Context) {
	e.hourLoop(ctx, e.rearm, "sending the digest of unusual behaviour failed", e.untilDigest,
		func() error { return e.digest(wctx) })
}

// hourLoop runs send whenever until says it is due, after an error again a while later. rearm tells it that until
// changed, failed is what to log.
func (e *Engine) hourLoop(ctx context.Context, rearm <-chan struct{}, failed string,
	until func(context.Context) (time.Duration, error), send func() error) {
	for ctx.Err() == nil {
		wait, err := until(ctx)
		if err == nil && wait <= 0 {
			if err = send(); err == nil {
				continue
			}
		}
		if err != nil {
			if ctx.Err() == nil {
				e.opt.Log.Error(failed, logging.Err(err))
			}
			wait = digestRetry
		}
		timer := time.NewTimer(min(wait, digestCheck))
		select {
		case <-ctx.Done():
		case <-rearm:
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
	told, err := e.queueDigest(ctx)
	if told {
		e.wake()
	}
	return err
}

// queueDigest queues the message, marks its signals and ticks off the day, all or nothing: no signal is told twice.
func (e *Engine) queueDigest(ctx context.Context) (told bool, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	settings, err := e.currentLocked(ctx)
	if err != nil {
		return false, err
	}
	now := e.opt.Now()
	err = e.tx(ctx, "queue digest", func(tx *sql.Tx) error {
		untold, err := undigested(ctx, tx, now)
		if err != nil {
			return fmt.Errorf("read signals to tell of: %w", err)
		}
		// The muted ones count as told: the owner wants to hear nothing of them, later neither.
		var done []int64
		loud := slices.DeleteFunc(untold, func(s digestSignal) bool {
			if s.muted {
				done = append(done, s.id)
			}
			return s.muted
		})
		if len(loud) > 0 {
			title, text := digestMessage(loud, now, For(settings.Sensitivity))
			queued, err := e.opt.Digest(ctx, tx, title, text)
			if err != nil {
				return err
			}
			if told = queued > 0; told {
				for _, s := range loud {
					done = append(done, s.id)
				}
			}
		}
		for _, id := range done {
			if _, err := tx.ExecContext(ctx, `UPDATE signal SET digested_at = ? WHERE id = ?`, now.UnixMilli(), id); err != nil {
				return err
			}
		}
		return setSetting(ctx, tx, keyDigestDay, strconv.Itoa(e.date(now, 0)))
	})
	return told && err == nil, err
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

// undigested returns the signals that count and no message told of: open ones, and those that joined an incident in
// silence as long as the owner did not resolve it.
func undigested(ctx context.Context, tx *sql.Tx, now time.Time) ([]digestSignal, error) {
	return selectAll(ctx, tx, func(rows *sql.Rows) (s digestSignal, err error) {
		var (
			name, ip   string
			registered sql.NullInt64
		)
		if err := rows.Scan(&s.id, &s.deviceID, &s.kind, &s.subject, &s.detail, &s.first, &name, &ip, &s.muted,
			&registered, &s.youngKnown); err != nil {
			return s, err
		}
		s.device = plainDevice(name, ip)
		if registered.Valid {
			s.registered = time.UnixMilli(registered.Int64)
		}
		return s, nil
	}, `SELECT s.id, s.device_id, s.kind, s.subject, s.detail, s.first_seen, `+store.DeviceLabel+`,
		coalesce((SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY last_seen DESC LIMIT 1), ''),
		coalesce(d.muted_until, 0) > ?1, a.registered_at,
		s.subject <> '' AND EXISTS (SELECT 1 FROM signal y WHERE y.kind = ?2 AND y.subject = s.subject
			AND y.state IN (?3, ?4))
		FROM signal s JOIN device d ON d.id = s.device_id LEFT JOIN domain_age a ON a.domain = s.subject
		WHERE s.digested_at IS NULL AND s.counted_at IS NOT NULL AND s.damped = 0 AND (s.state = ?3 OR s.state = ?4
			AND EXISTS (SELECT 1 FROM incident i WHERE i.id = s.incident_id AND i.state = ?5))
		ORDER BY s.first_seen, s.id`,
		now.UnixMilli(), store.SignalYoungDestination, store.SignalOpen, store.SignalEscalated, store.IncidentOpen)
}

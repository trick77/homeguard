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

// digestLoop sends the digest once a day at the hour set.
func (e *Engine) digestLoop(ctx, wctx context.Context) {
	for ctx.Err() == nil {
		wait, err := e.untilDigest(ctx)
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
	if today := e.date(now, 0); today == e.digestDay || strconv.Itoa(today) == done {
		d++
	}
	return time.Date(y, m, d, settings.DigestHour, 0, 0, 0, e.opt.Location).Sub(now), nil
}

// digest sends today's message about the open signals none told of yet.
func (e *Engine) digest(ctx context.Context) error {
	release, err := e.claim(ctx)
	if err != nil {
		return err
	}
	defer release()
	now := e.opt.Now()
	today := e.date(now, 0)
	settings, err := e.current(ctx)
	if err != nil {
		return err
	}
	untold, err := e.undigested(ctx, now)
	if err != nil {
		return fmt.Errorf("read open signals: %w", err)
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
	e.digestDay = today // also if the write below fails: never twice a day

	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tx(ctx, "mark digest", func(tx *sql.Tx) error {
		for _, id := range told {
			if _, err := tx.ExecContext(ctx, `UPDATE signal SET digested_at = ? WHERE id = ?`, now.UnixMilli(), id); err != nil {
				return err
			}
		}
		return setSetting(ctx, tx, keyDigestDay, strconv.Itoa(today))
	})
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

func (e *Engine) undigested(ctx context.Context, now time.Time) ([]digestSignal, error) {
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT s.id, s.device_id, s.kind, s.subject, s.detail, s.first_seen, d.name,
		coalesce((SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY last_seen DESC LIMIT 1), ''),
		coalesce(d.muted_until, 0) > ?1, a.registered_at,
		s.subject <> '' AND EXISTS (SELECT 1 FROM signal y WHERE y.kind = ?2 AND y.subject = s.subject AND y.state = ?3)
		FROM signal s JOIN device d ON d.id = s.device_id LEFT JOIN domain_age a ON a.domain = s.subject
		WHERE s.state = ?3 AND s.digested_at IS NULL ORDER BY s.first_seen, s.id`,
		now.UnixMilli(), store.SignalYoungDestination, store.SignalOpen)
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

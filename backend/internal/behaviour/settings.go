package behaviour

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// Keys of the table setting.
const (
	keySensitivity   = "behaviour_sensitivity"
	keyDigestHour    = "behaviour_digest_hour"
	keyRDAP          = "behaviour_rdap"
	keyWeeklySummary = "behaviour_weekly_summary"
	keyBackfilled    = "behaviour_backfilled"
	keyDigestDay     = "behaviour_digest_day"
	keySummaryWeek   = "behaviour_summary_week" // the Monday of the last one, yyyymmdd
)

func defaultSettings() Settings {
	return Settings{Sensitivity: Normal, DigestHour: 8, RDAP: true, WeeklySummary: true}
}

// Settings returns the stored settings, the default for each one never set.
func (e *Engine) Settings(ctx context.Context) (Settings, error) {
	s := defaultSettings()
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT key, value FROM setting WHERE key IN (?, ?, ?, ?)`,
		keySensitivity, keyDigestHour, keyRDAP, keyWeeklySummary)
	if err != nil {
		return s, fmt.Errorf("read behaviour settings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return defaultSettings(), fmt.Errorf("read behaviour settings: %w", err)
		}
		switch key {
		case keySensitivity:
			if l, ok := ParseLevel(value); ok {
				s.Sensitivity = l
			}
		case keyDigestHour:
			if h, err := strconv.Atoi(value); err == nil && validHour(h) {
				s.DigestHour = h
			}
		case keyRDAP:
			if on, err := strconv.ParseBool(value); err == nil {
				s.RDAP = on
			}
		case keyWeeklySummary:
			if on, err := strconv.ParseBool(value); err == nil {
				s.WeeklySummary = on
			}
		}
	}
	if err := rows.Err(); err != nil {
		return defaultSettings(), fmt.Errorf("read behaviour settings: %w", err)
	}
	return s, nil
}

// SetSettings stores s; a running engine follows it at once. ErrInvalid for a value out of range.
func (e *Engine) SetSettings(ctx context.Context, s Settings) error {
	if _, ok := ParseLevel(string(s.Sensitivity)); !ok {
		return fmt.Errorf("%w: sensitivity %q", ErrInvalid, s.Sensitivity)
	}
	if !validHour(s.DigestHour) {
		return fmt.Errorf("%w: digest hour %d", ErrInvalid, s.DigestHour)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.tx(ctx, "store behaviour settings", func(tx *sql.Tx) error {
		return errors.Join(
			setSetting(ctx, tx, keySensitivity, string(s.Sensitivity)),
			setSetting(ctx, tx, keyDigestHour, strconv.Itoa(s.DigestHour)),
			setSetting(ctx, tx, keyRDAP, strconv.FormatBool(s.RDAP)),
			setSetting(ctx, tx, keyWeeklySummary, strconv.FormatBool(s.WeeklySummary)),
		)
	})
	if err != nil {
		return err
	}
	e.settings = &s
	nudge(e.rearm)
	nudge(e.rearmSummary)
	return nil
}

func validHour(h int) bool { return h >= 0 && h <= 23 }

func setSetting(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// setting returns a stored value, "" when there is none.
func (e *Engine) setting(ctx context.Context, key string) (string, error) {
	var value string
	err := e.opt.DB.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

// current returns the settings in force.
func (e *Engine) current(ctx context.Context) (Settings, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.currentLocked(ctx)
}

func (e *Engine) currentLocked(ctx context.Context) (Settings, error) {
	if e.settings == nil {
		s, err := e.Settings(ctx)
		if err != nil {
			return s, err
		}
		e.settings = &s
	}
	return *e.settings, nil
}

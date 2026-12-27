package behaviour

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/store"
)

const (
	candidateBuffer = 256
	askEvery        = 5 * time.Second
	asksPerDay      = 200
	// askAgainAfter is how long an unknown registration date or an error stands.
	askAgainAfter = day
	maxErrorText  = 200

	maxDeviceText = 64
	maxNameText   = 253 // a whole domain name
	maxLines      = 10  // of a message
)

// detail is what a signal was raised for, stored as its JSON.
type detail struct {
	Count      int      `json:"count,omitempty"`
	IntervalS  int64    `json:"interval_s,omitempty"`
	SpanS      int64    `json:"span_s,omitempty"`
	Examples   []string `json:"examples,omitempty"`
	Registered string   `json:"registered,omitempty"` // yyyy-mm-dd
}

// Reason is the plain-English sentence of a signal from its detail JSON. It holds names from the network as they are:
// for a message they have to be made harmless first.
func Reason(kind, subject, detail string) string {
	return reason(kind, subject, detail, func(s string) string { return s })
}

// plainReason is Reason for a message.
func plainReason(s signal) string {
	return reason(s.kind, s.subject, s.detail, func(s string) string { return notify.Plain(s, maxNameText) })
}

func reason(kind, subject, raw string, clean func(string) string) string {
	var d detail
	_ = json.Unmarshal([]byte(raw), &d) // without its numbers the sentence is only less exact
	subject = clean(subject)
	switch kind {
	case store.SignalNewDestination:
		return fmt.Sprintf("Asked for %s, which no device here asked for before.", subject)
	case store.SignalBeacon:
		if d.Count == 0 {
			return fmt.Sprintf("Asked for %s at regular intervals.", subject)
		}
		return fmt.Sprintf("Asked for %s %d times within %s, regularly every %s.", subject, d.Count,
			span(d.SpanS), strings.TrimPrefix(span(d.IntervalS), "1 "))
	case store.SignalNXBurst:
		if d.Count == 0 {
			return "Asked for many names that do not exist."
		}
		text := fmt.Sprintf("Asked for %d names that do not exist within %s", d.Count, span(int64(NXBurstWindow.Seconds())))
		if len(d.Examples) > 0 {
			names := make([]string, len(d.Examples))
			for i, n := range d.Examples {
				names[i] = clean(n)
			}
			text += ", such as " + strings.Join(names, ", ")
		}
		return text + "."
	case store.SignalLookupData:
		if d.Count == 0 {
			return fmt.Sprintf("Asked for long random names under %s, which can carry data out.", subject)
		}
		return fmt.Sprintf("Asked for %d long random names under %s within %s, which can carry data out.", d.Count,
			subject, span(int64(LookupDataWindow.Seconds())))
	case store.SignalYoungDestination:
		if d.Registered == "" {
			return fmt.Sprintf("Asked for %s, which was registered only recently.", subject)
		}
		return fmt.Sprintf("Asked for %s, which was registered only on %s.", subject, clean(d.Registered))
	}
	return "Behaved unusually."
}

// span says a duration in the largest unit that keeps it fairly exact.
func span(seconds int64) string {
	n, unit := seconds, "second"
	switch {
	case seconds >= 5400 || seconds == 3600:
		n, unit = int64(math.Round(float64(seconds)/3600)), "hour"
	case seconds >= 90 || seconds == 60:
		n, unit = int64(math.Round(float64(seconds)/60)), "minute"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// hit handles what a detector found. While the device learns it becomes normal; afterwards it raises a signal, unless
// it is normal. A signal is returned only when it is new, not when it counts on an open one.
func (e *Engine) hit(ctx context.Context, p *profile, kind, subject string, d detail, at time.Time) (*signal, error) {
	key, ts := normalKey{kind, subject}, at.UnixMilli()
	if p.learning() {
		_, err := e.opt.DB.ExecContext(ctx, `INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
			SELECT ?1, ?2, ?3, ?4, ?5, ?5 WHERE EXISTS (SELECT 1 FROM device WHERE id = ?1)
			ON CONFLICT (device_id, kind, subject) DO UPDATE SET last_seen = max(last_seen, excluded.last_seen)`,
			p.id, kind, subject, store.NormalLearned, ts)
		if err != nil {
			return nil, fmt.Errorf("learn %s: %w", kind, err)
		}
		p.normal[key] = struct{}{}
		return nil, nil
	}
	if _, ok := p.normal[key]; ok {
		res, err := e.opt.DB.ExecContext(ctx, `UPDATE normal SET last_seen = max(last_seen, ?)
			WHERE device_id = ? AND kind = ? AND subject = ?`, ts, p.id, kind, subject)
		if err != nil {
			return nil, fmt.Errorf("refresh %s: %w", kind, err)
		}
		if n, err := res.RowsAffected(); err != nil || n > 0 {
			return nil, err
		}
		delete(p.normal, key) // expired
	}

	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	s := signal{deviceID: p.id, kind: kind, subject: subject, detail: string(raw), first: ts}
	var count int
	err = e.opt.DB.QueryRowContext(ctx, `INSERT INTO signal (device_id, kind, subject, detail, state, first_seen, last_seen)
		SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?6 WHERE EXISTS (SELECT 1 FROM device WHERE id = ?1)
		ON CONFLICT (device_id, kind, subject) WHERE state = 'open' DO UPDATE SET count = count + 1,
		last_seen = max(last_seen, excluded.last_seen), detail = excluded.detail
		RETURNING id, count`, p.id, kind, subject, s.detail, store.SignalOpen, ts).Scan(&s.id, &count)
	if errors.Is(err, sql.ErrNoRows) {
		delete(e.devices, p.id) // the device was deleted meanwhile
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("raise %s: %w", kind, err)
	}
	if count > 1 {
		return nil, nil
	}
	return &s, nil
}

// follow does what a new signal entails. Failures are logged: the signal itself is stored.
func (e *Engine) follow(ctx context.Context, s signal) {
	if e.opt.Registered != nil && s.kind != store.SignalNXBurst && s.kind != store.SignalYoungDestination {
		// With the question switched off none queue up for the day it is switched on.
		if settings, err := e.current(ctx); err == nil && settings.RDAP {
			select {
			case e.candidates <- s:
			default:
				e.opt.Log.Debug("too many domains wait for their registration date, one skipped")
			}
		}
	}
	if err := e.escalate(ctx, s); err != nil {
		e.opt.Log.Error("opening an incident for unusual behaviour failed", logging.Err(err))
	}
}

// escalate hands a new signal to the device's open behaviour incident, or opens one when the recent signals add up.
// After a failure they stay open, the next new signal tries again.
func (e *Engine) escalate(ctx context.Context, s signal) error {
	release, err := e.claim(ctx)
	if err != nil {
		return err
	}
	defer release()
	settings, err := e.current(ctx)
	if err != nil {
		return err
	}
	open, err := e.openSignals(ctx, s.deviceID)
	if err != nil {
		return fmt.Errorf("read open signals: %w", err)
	}
	if !slices.ContainsFunc(open, func(o signal) bool { return o.id == s.id }) {
		return nil // closed, or taken into an incident, meanwhile
	}
	var ongoing bool
	if err := e.opt.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM incident
		WHERE device_id = ? AND kind = ? AND state = ?)`, s.deviceID, store.IncidentKindBehaviour, store.IncidentOpen).
		Scan(&ongoing); err != nil {
		return fmt.Errorf("look for an open incident: %w", err)
	}
	picked := []signal{s}
	if !ongoing {
		picked = nil
		var kinds []string
		for _, o := range open {
			if s.first-o.first <= EscalationWindow.Milliseconds() {
				picked, kinds = append(picked, o), append(kinds, o.kind)
			}
		}
		if !Escalates(kinds, For(settings.Sensitivity)) {
			return nil
		}
	}

	device, err := e.deviceName(ctx, s.deviceID)
	if err != nil {
		return fmt.Errorf("read device name: %w", err)
	}
	lines := make([]string, len(picked))
	for i, o := range picked {
		lines[i] = plainReason(o)
	}
	incident, err := e.opt.OpenIncident(ctx, s.deviceID, "Unusual behaviour on "+device, body(lines), time.UnixMilli(s.first))
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tx(ctx, "escalate signals", func(tx *sql.Tx) error {
		for _, o := range picked {
			if _, err := tx.ExecContext(ctx, `UPDATE signal SET state = ?, closed_at = ?, incident_id = ?
				WHERE id = ? AND device_id = ? AND state = ?`, store.SignalEscalated, e.opt.Now().UnixMilli(), incident,
				o.id, o.deviceID, store.SignalOpen); err != nil {
				return err
			}
		}
		return nil
	})
}

// claim waits for the right to turn signals into a message, see Engine.notifying.
func (e *Engine) claim(ctx context.Context) (release func(), err error) {
	select {
	case e.notifying <- struct{}{}:
		return func() { <-e.notifying }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *Engine) openSignals(ctx context.Context, deviceID int64) ([]signal, error) {
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT id, device_id, kind, subject, detail, first_seen FROM signal
		WHERE device_id = ? AND state = ? ORDER BY first_seen, id`, deviceID, store.SignalOpen)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []signal
	for rows.Next() {
		var s signal
		if err := rows.Scan(&s.id, &s.deviceID, &s.kind, &s.subject, &s.detail, &s.first); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (e *Engine) deviceName(ctx context.Context, id int64) (string, error) {
	var name, ip string
	err := e.opt.DB.QueryRowContext(ctx, `SELECT name, coalesce((SELECT ip FROM device_addr WHERE device_id = device.id
		ORDER BY last_seen DESC LIMIT 1), '') FROM device WHERE id = ?`, id).Scan(&name, &ip)
	return plainDevice(name, ip), err
}

// plainDevice names a device in a message. Devices choose their names themselves.
func plainDevice(name, ip string) string {
	if name = notify.Plain(name, maxDeviceText); name != "" {
		return name
	}
	if ip != "" {
		return ip
	}
	return "an unknown device"
}

// body joins the lines of a message, those beyond maxLines only counted.
func body(lines []string) string {
	if more := len(lines) - maxLines; more > 0 {
		lines = append(slices.Clone(lines[:maxLines]), fmt.Sprintf("and %d more", more))
	}
	return strings.Join(lines, "\n")
}

// ageLoop finds out how old the domains of new signals are, one after the other.
func (e *Engine) ageLoop(ctx, wctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case s := <-e.candidates:
			reg, err := e.registration(ctx, s)
			if err == nil && reg.known {
				err = e.raiseYoung(wctx, s, reg.at)
			}
			if err != nil && ctx.Err() == nil {
				e.opt.Log.Warn("finding out a domain's age failed", logging.Err(err))
			}
		}
	}
}

// registration returns when the signal's domain was registered: from an earlier answer, or from the registry as long
// as the signal is open.
func (e *Engine) registration(ctx context.Context, s signal) (registration, error) {
	if wanted, err := e.wantsAge(ctx, s); err != nil || !wanted {
		return registration{}, err
	}
	stored, found, err := e.storedAge(ctx, s.subject)
	if err != nil || found {
		return stored, err
	}
	if !e.lastAsk.IsZero() {
		pause := time.NewTimer(askEvery - time.Since(e.lastAsk))
		defer pause.Stop()
		select {
		case <-ctx.Done():
			return registration{}, ctx.Err()
		case <-pause.C:
		}
		// Closed, or the question forbidden, while waiting.
		if wanted, err := e.wantsAge(ctx, s); err != nil || !wanted {
			return registration{}, err
		}
	}
	now := e.opt.Now()
	y, m, d := now.In(e.opt.Location).Date()
	var asked int
	if err := e.opt.DB.QueryRowContext(ctx, `SELECT count(*) FROM domain_age WHERE checked_at >= ?`,
		time.Date(y, m, d, 0, 0, 0, 0, e.opt.Location).UnixMilli()).Scan(&asked); err != nil {
		return registration{}, err
	}
	if asked >= asksPerDay {
		e.opt.Log.Debug("enough registration dates asked for today, one skipped")
		return registration{}, nil
	}

	e.lastAsk = time.Now()
	at, known, askErr := e.opt.Registered(ctx, s.subject)
	if ctx.Err() != nil {
		return registration{}, ctx.Err() // says nothing about the domain
	}
	reg := registration{at: at, known: known && askErr == nil}
	text := ""
	if askErr != nil {
		text = notify.Plain(askErr.Error(), maxErrorText)
	}
	if _, err := e.write(ctx, `INSERT INTO domain_age (domain, registered_at, checked_at, error)
		VALUES (?, ?, ?, ?) ON CONFLICT (domain) DO UPDATE SET registered_at = excluded.registered_at,
		checked_at = excluded.checked_at, error = excluded.error`, s.subject,
		sql.NullInt64{Int64: at.UnixMilli(), Valid: reg.known}, now.UnixMilli(), text); err != nil {
		return reg, errors.Join(askErr, err)
	}
	return reg, askErr
}

// wantsAge says whether the age of the signal's domain still matters and may be asked for.
func (e *Engine) wantsAge(ctx context.Context, s signal) (bool, error) {
	if settings, err := e.current(ctx); err != nil || !settings.RDAP {
		return false, err
	}
	_, open, err := e.openDevice(ctx, s)
	return open, err
}

// openDevice returns the device of a signal that is still open. It may have changed: devices are merged.
func (e *Engine) openDevice(ctx context.Context, s signal) (id int64, open bool, err error) {
	// Kind and subject too: SQLite reuses the id of a deleted row.
	err = e.opt.DB.QueryRowContext(ctx, `SELECT device_id FROM signal WHERE id = ? AND kind = ? AND subject = ? AND state = ?`,
		s.id, s.kind, s.subject, store.SignalOpen).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// storedAge returns an earlier answer that still stands.
func (e *Engine) storedAge(ctx context.Context, domain string) (reg registration, found bool, err error) {
	var (
		at      sql.NullInt64
		checked int64
	)
	err = e.opt.DB.QueryRowContext(ctx, `SELECT registered_at, checked_at FROM domain_age WHERE domain = ?`, domain).
		Scan(&at, &checked)
	if errors.Is(err, sql.ErrNoRows) {
		return registration{}, false, nil
	}
	if err != nil {
		return registration{}, false, err
	}
	if at.Valid {
		return registration{at: time.UnixMilli(at.Int64), known: true}, true, nil
	}
	return registration{}, e.opt.Now().Sub(time.UnixMilli(checked)).Abs() < askAgainAfter, nil
}

// raiseYoung raises young_destination next to a signal that is still open, if its domain is young.
func (e *Engine) raiseYoung(ctx context.Context, base signal, registered time.Time) error {
	raised, err := e.young(ctx, base, registered)
	if raised != nil {
		e.follow(ctx, *raised)
	}
	return err
}

func (e *Engine) young(ctx context.Context, base signal, registered time.Time) (*signal, error) {
	e.mu.Lock() // no action closes the base signal in between
	defer e.mu.Unlock()
	settings, err := e.currentLocked(ctx)
	if err != nil {
		return nil, err
	}
	now := e.opt.Now()
	if !Young(registered, now, For(settings.Sensitivity)) {
		return nil, nil
	}
	device, open, err := e.openDevice(ctx, base)
	if err != nil || !open {
		return nil, err
	}
	p, err := e.profile(ctx, device)
	if err != nil || p == nil {
		return nil, err
	}
	return e.hit(ctx, p, store.SignalYoungDestination, base.subject,
		detail{Registered: registered.UTC().Format(time.DateOnly)}, now)
}

// Dismiss closes an open signal; the same behaviour raises another one.
func (e *Engine) Dismiss(ctx context.Context, signalID int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	res, err := e.opt.DB.ExecContext(ctx, `UPDATE signal SET state = ?, closed_at = ? WHERE id = ? AND state = ?`,
		store.SignalDismissed, e.opt.Now().UnixMilli(), signalID, store.SignalOpen)
	if err != nil {
		return fmt.Errorf("dismiss signal: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("dismiss signal: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkNormal declares what a signal stands for normal on its device: it closes the signal and raises none any more.
func (e *Engine) MarkNormal(ctx context.Context, signalID int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var (
		device int64
		key    normalKey
	)
	err := e.tx(ctx, "mark signal as normal", func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT device_id, kind, subject FROM signal WHERE id = ?`, signalID).
			Scan(&device, &key.kind, &key.subject)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		now := e.opt.Now().UnixMilli()
		if _, err := tx.ExecContext(ctx, `INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
			VALUES (?1, ?2, ?3, ?4, ?5, ?5) ON CONFLICT (device_id, kind, subject) DO UPDATE SET
			created_at = CASE source WHEN excluded.source THEN created_at ELSE excluded.created_at END,
			source = excluded.source, last_seen = max(last_seen, excluded.last_seen)`,
			device, key.kind, key.subject, store.NormalOwner, now); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE signal SET state = ?, closed_at = ?
			WHERE device_id = ? AND kind = ? AND subject = ? AND state = ?`,
			store.SignalNormal, now, device, key.kind, key.subject, store.SignalOpen)
		return err
	})
	if err != nil {
		return err
	}
	if p := e.devices[device]; p != nil {
		p.normal[key] = struct{}{}
	}
	return nil
}

// Unlearn takes back the owner's word that something is normal.
func (e *Engine) Unlearn(ctx context.Context, normalID int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var (
		device int64
		key    normalKey
	)
	err := e.opt.DB.QueryRowContext(ctx, `DELETE FROM normal WHERE id = ? AND source = ? RETURNING device_id, kind, subject`,
		normalID, store.NormalOwner).Scan(&device, &key.kind, &key.subject)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("unlearn: %w", err)
	}
	if p := e.devices[device]; p != nil {
		delete(p.normal, key)
	}
	return nil
}

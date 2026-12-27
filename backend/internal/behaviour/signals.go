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
	// ageStandsFor is how long a known one does: a domain can lapse and be registered anew.
	ageStandsFor = 90 * day
	// requeueEvery is how often the open signals are looked through for a domain of unknown age.
	requeueEvery = 30 * time.Minute
	maxErrorText = 200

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

// learn files what a detector found on a learning device as normal. Nothing happens for a device that is gone.
func learn(ctx context.Context, db interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}, device int64, key normalKey, h habit) error {
	_, err := db.ExecContext(ctx, `INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
		SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE EXISTS (SELECT 1 FROM device WHERE id = ?1)
		ON CONFLICT (device_id, kind, subject) DO UPDATE SET last_seen = max(last_seen, excluded.last_seen)`,
		device, key.kind, key.subject, store.NormalLearned, h.first, h.last)
	if err != nil {
		return fmt.Errorf("learn %s: %w", key.kind, err)
	}
	return nil
}

// hit handles what a detector found. While the device learns it becomes normal; afterwards it raises a signal, unless
// it is normal. The signal is returned for follow: a new one, or the one it counts on, open or part of the device's
// open incident. That is no load: every detector starts over after a hit, so a repeat is a whole new burst or run.
func (e *Engine) hit(ctx context.Context, p *profile, kind, subject string, d detail, at time.Time) (*signal, error) {
	key, ts := normalKey{kind, subject}, at.UnixMilli()
	if p.learning() {
		if err := learn(ctx, e.opt.DB, p.id, key, habit{ts, ts}); err != nil {
			return nil, err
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
	s := signal{deviceID: p.id, kind: kind, subject: subject, detail: string(raw)}
	err = e.opt.DB.QueryRowContext(ctx, `UPDATE signal SET count = count + 1, last_seen = max(last_seen, ?), detail = ?
		WHERE id = (SELECT s.id FROM signal s JOIN incident i ON i.id = s.incident_id
			WHERE s.device_id = ? AND s.kind = ? AND s.subject = ? AND s.state = ? AND i.kind = ? AND i.state = ?
			ORDER BY s.id DESC LIMIT 1) RETURNING id, state, count, first_seen, last_seen`,
		ts, s.detail, p.id, kind, subject, store.SignalEscalated, store.IncidentKindBehaviour, store.IncidentOpen).
		Scan(&s.id, &s.state, &s.count, &s.first, &s.last)
	if err == nil {
		return &s, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("repeat %s: %w", kind, err)
	}
	err = e.opt.DB.QueryRowContext(ctx, `INSERT INTO signal (device_id, kind, subject, detail, state, first_seen, last_seen)
		SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?6 WHERE EXISTS (SELECT 1 FROM device WHERE id = ?1)
		ON CONFLICT (device_id, kind, subject) WHERE state = 'open' DO UPDATE SET count = count + 1,
		last_seen = max(last_seen, excluded.last_seen), detail = excluded.detail
		RETURNING id, state, count, first_seen, last_seen`, p.id, kind, subject, s.detail, store.SignalOpen, ts).
		Scan(&s.id, &s.state, &s.count, &s.first, &s.last)
	if errors.Is(err, sql.ErrNoRows) {
		delete(e.devices, p.id) // the device was deleted meanwhile
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("raise %s: %w", kind, err)
	}
	return &s, nil
}

// follow does what a signal entails, a new or a repeated one. Failures are logged: the signal itself is stored.
func (e *Engine) follow(ctx context.Context, s signal) {
	if s.count == 1 && s.kind != store.SignalNXBurst && s.kind != store.SignalYoungDestination {
		e.queueAge(ctx, s.subject)
	}
	if err := e.escalate(ctx, s); err != nil {
		e.opt.Log.Error("opening an incident for unusual behaviour failed", logging.Err(err))
	}
}

// queueAge lets the age loop find out how old a domain is, unless it waits for that already. What finds no place is
// queued again by queueUnknownAges.
func (e *Engine) queueAge(ctx context.Context, domain string) {
	if e.opt.Registered == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	// With the question switched off none wait for the moment it is switched on.
	if settings, err := e.currentLocked(ctx); err != nil || !settings.RDAP {
		return
	}
	if _, ok := e.waiting[domain]; ok {
		return
	}
	select {
	case e.candidates <- domain:
		e.waiting[domain] = struct{}{}
	default:
		e.opt.Log.Debug("too many domains wait for their registration date, one skipped")
	}
}

// queueUnknownAges queues the domains of open signals that nothing is known about, or no longer: a failed question, the
// daily limit or a restart must not be the end of it.
func (e *Engine) queueUnknownAges(ctx context.Context) error {
	if e.opt.Registered == nil {
		return nil
	}
	if settings, err := e.current(ctx); err != nil || !settings.RDAP {
		return err
	}
	domains, err := e.unknownAges(ctx)
	if err != nil {
		return fmt.Errorf("read domains of unknown age: %w", err)
	}
	for _, d := range domains {
		e.queueAge(ctx, d)
	}
	return nil
}

func (e *Engine) unknownAges(ctx context.Context) ([]string, error) {
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT s.subject FROM signal s LEFT JOIN domain_age a ON a.domain = s.subject
		WHERE s.state = ? AND s.kind NOT IN (?, ?)
		AND (a.domain IS NULL OR abs(? - a.checked_at) >= CASE WHEN a.registered_at IS NULL THEN ? ELSE ? END)
		GROUP BY s.subject ORDER BY min(s.first_seen) LIMIT ?`,
		store.SignalOpen, store.SignalNXBurst, store.SignalYoungDestination,
		e.opt.Now().UnixMilli(), askAgainAfter.Milliseconds(), ageStandsFor.Milliseconds(), candidateBuffer)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// escalate counts a signal on the device's open behaviour incident, or opens one when the recent signals add up. After
// a failure they stay open, the next signal of the device tries again.
func (e *Engine) escalate(ctx context.Context, s signal) error {
	release, err := e.claim(ctx)
	if err != nil {
		return err
	}
	defer release()
	picked, err := e.pick(ctx, s)
	if err != nil || len(picked) == 0 {
		return err
	}
	device, err := e.deviceName(ctx, s.deviceID)
	if err != nil {
		return fmt.Errorf("read device name: %w", err)
	}
	lines := make([]string, len(picked))
	for i, o := range picked {
		lines[i] = plainReason(o)
	}
	incident, queued, err := e.opt.OpenIncident(ctx, s.deviceID, "Unusual behaviour on "+device, body(lines),
		time.UnixMilli(s.last))
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.opt.Now().UnixMilli()
	return e.tx(ctx, "escalate signals", func(tx *sql.Tx) error {
		for _, o := range picked {
			// Without a message the digest has to tell of them.
			if _, err := tx.ExecContext(ctx, `UPDATE signal SET state = ?1, closed_at = coalesce(closed_at, ?2),
				incident_id = ?3, digested_at = CASE WHEN ?4 THEN coalesce(digested_at, ?2) ELSE digested_at END
				WHERE id = ?5 AND device_id = ?6 AND state IN (?1, ?7)`, store.SignalEscalated, now, incident, queued,
				o.id, o.deviceID, store.SignalOpen); err != nil {
				return err
			}
		}
		return nil
	})
}

// pick returns the signals that go into an incident because of s, none when they do not add up.
func (e *Engine) pick(ctx context.Context, s signal) ([]signal, error) {
	settings, err := e.current(ctx)
	if err != nil {
		return nil, err
	}
	// Whether an incident is open, and whether s is part of it.
	var ongoing, inside bool
	if err := e.opt.DB.QueryRowContext(ctx, `SELECT count(*) > 0,
		count(*) FILTER (WHERE EXISTS (SELECT 1 FROM signal WHERE id = ?1 AND state = ?2 AND incident_id = i.id)) > 0
		FROM incident i WHERE device_id = ?3 AND kind = ?4 AND state = ?5`, s.id, store.SignalEscalated, s.deviceID,
		store.IncidentKindBehaviour, store.IncidentOpen).Scan(&ongoing, &inside); err != nil {
		return nil, fmt.Errorf("look for an open incident: %w", err)
	}
	open, err := e.openSignals(ctx, s.deviceID)
	if err != nil {
		return nil, fmt.Errorf("read open signals: %w", err)
	}
	var picked []signal
	if s.state == store.SignalEscalated {
		if !inside {
			return nil, nil // the owner dealt with it meanwhile
		}
		picked = append(picked, s)
	} else if !slices.ContainsFunc(open, func(o signal) bool { return o.id == s.id }) {
		return nil, nil // closed, or taken into an incident, meanwhile
	}
	// Also beside an open incident: signals it told of stay open when marking them failed.
	for _, o := range open {
		// A young domain takes along what it was looked up for, however old: the age may be known days later.
		if s.last-o.last <= EscalationWindow.Milliseconds() ||
			s.kind == store.SignalYoungDestination && o.subject == s.subject {
			picked = append(picked, o)
		}
	}
	if ongoing {
		return picked, nil
	}
	kinds := make([]string, len(picked))
	for i, o := range picked {
		kinds[i] = o.kind
	}
	if !Escalates(kinds, For(settings.Sensitivity)) {
		return nil, nil
	}
	return picked, nil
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
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT id, device_id, kind, subject, detail, state, count, first_seen,
		last_seen FROM signal WHERE device_id = ? AND state = ? ORDER BY first_seen, id`, deviceID, store.SignalOpen)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []signal
	for rows.Next() {
		var s signal
		if err := rows.Scan(&s.id, &s.deviceID, &s.kind, &s.subject, &s.detail, &s.state, &s.count, &s.first,
			&s.last); err != nil {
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

// ageLoop finds out how old the domains of open signals are, one after the other.
func (e *Engine) ageLoop(ctx, wctx context.Context) {
	requeue := time.NewTicker(requeueEvery)
	defer requeue.Stop()
	queueUnknown := func() {
		if err := e.queueUnknownAges(ctx); err != nil && ctx.Err() == nil {
			e.opt.Log.Warn("looking for domains of unknown age failed", logging.Err(err))
		}
	}
	queueUnknown()
	for {
		select {
		case <-ctx.Done():
			return
		case <-requeue.C:
			queueUnknown()
		case domain := <-e.candidates:
			// Before the work, not after it: a signal raised meanwhile must get its place.
			e.mu.Lock()
			delete(e.waiting, domain)
			e.mu.Unlock()
			reg, err := e.registration(ctx, domain)
			if err == nil && reg.known {
				err = e.raiseYoung(wctx, domain, reg.at)
			}
			if err != nil && ctx.Err() == nil {
				e.opt.Log.Warn("finding out a domain's age failed", logging.Err(err))
			}
		}
	}
}

// registration returns when a domain was registered: from an earlier answer, or from the registry as long as a signal
// about it is open.
func (e *Engine) registration(ctx context.Context, domain string) (registration, error) {
	if wanted, err := e.wantsAge(ctx, domain); err != nil || !wanted {
		return registration{}, err
	}
	stored, found, err := e.storedAge(ctx, domain)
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
		if wanted, err := e.wantsAge(ctx, domain); err != nil || !wanted {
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
	at, known, askErr := e.opt.Registered(ctx, domain)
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
		checked_at = excluded.checked_at, error = excluded.error`, domain,
		sql.NullInt64{Int64: at.UnixMilli(), Valid: reg.known}, now.UnixMilli(), text); err != nil {
		return reg, errors.Join(askErr, err)
	}
	return reg, askErr
}

// wantsAge says whether the age of a domain still matters and may be asked for.
func (e *Engine) wantsAge(ctx context.Context, domain string) (bool, error) {
	if settings, err := e.current(ctx); err != nil || !settings.RDAP {
		return false, err
	}
	devices, err := e.devicesWithoutAge(ctx, domain)
	return len(devices) > 0, err
}

// devicesWithoutAge returns the devices with an open signal about the domain that raised no young_destination since.
// Read anew each time: devices are merged and signals closed while a registry answers.
func (e *Engine) devicesWithoutAge(ctx context.Context, domain string) ([]int64, error) {
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT DISTINCT s.device_id FROM signal s
		WHERE s.subject = ?1 AND s.state = ?2 AND s.kind NOT IN (?3, ?4) AND NOT EXISTS (SELECT 1 FROM signal y
			WHERE y.device_id = s.device_id AND y.kind = ?4 AND y.subject = ?1 AND y.last_seen >= s.first_seen)
		ORDER BY s.device_id`, domain, store.SignalOpen, store.SignalNXBurst, store.SignalYoungDestination)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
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
	stands := askAgainAfter
	if at.Valid {
		reg, stands = registration{at: time.UnixMilli(at.Int64), known: true}, ageStandsFor
	}
	if e.opt.Now().Sub(time.UnixMilli(checked)).Abs() >= stands {
		return registration{}, false, nil
	}
	return reg, true, nil
}

// raiseYoung raises young_destination next to the open signals about a domain, if it is young.
func (e *Engine) raiseYoung(ctx context.Context, domain string, registered time.Time) error {
	raised, err := e.young(ctx, domain, registered)
	for _, s := range raised {
		e.follow(ctx, s)
	}
	return err
}

// young returns the signals it raised, also next to an error.
func (e *Engine) young(ctx context.Context, domain string, registered time.Time) (raised []signal, err error) {
	e.mu.Lock() // no action closes a signal in between
	defer e.mu.Unlock()
	settings, err := e.currentLocked(ctx)
	if err != nil {
		return nil, err
	}
	now := e.opt.Now()
	if !Young(registered, now, For(settings.Sensitivity)) {
		return nil, nil
	}
	devices, err := e.devicesWithoutAge(ctx, domain)
	if err != nil {
		return nil, err
	}
	for _, id := range devices {
		p, err := e.profile(ctx, id)
		if err != nil {
			return raised, err
		}
		if p == nil {
			continue
		}
		s, err := e.hit(ctx, p, store.SignalYoungDestination, domain,
			detail{Registered: registered.UTC().Format(time.DateOnly)}, now)
		if err != nil {
			return raised, err
		}
		if s != nil {
			raised = append(raised, *s)
		}
	}
	return raised, nil
}

// Dismiss closes an open signal; the same behaviour raises another one, a beacon only after a whole new run.
func (e *Engine) Dismiss(ctx context.Context, signalID int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var (
		device int64
		key    normalKey
	)
	err := e.opt.DB.QueryRowContext(ctx, `UPDATE signal SET state = ?, closed_at = ? WHERE id = ? AND state = ?
		RETURNING device_id, kind, subject`, store.SignalDismissed, e.opt.Now().UnixMilli(), signalID, store.SignalOpen).
		Scan(&device, &key.kind, &key.subject)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("dismiss signal: %w", err)
	}
	if p := e.devices[device]; p != nil {
		p.restart(key)
	}
	return nil
}

// restart forgets the calls collected since a beacon was found. A signal expires long after beaconAge, there is none
// to forget then.
func (p *profile) restart(key normalKey) {
	if key.kind == store.SignalBeacon {
		delete(p.beacons, key.subject)
	}
}

// MarkNormal declares what a signal stands for normal on its device: it closes the signal, also one that is part of an
// incident, and raises none any more.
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
		_, err = tx.ExecContext(ctx, `UPDATE signal SET state = ?, closed_at = coalesce(closed_at, ?)
			WHERE device_id = ? AND kind = ? AND subject = ? AND state IN (?, ?)`,
			store.SignalNormal, now, device, key.kind, key.subject, store.SignalOpen, store.SignalEscalated)
		return err
	})
	if err != nil {
		return err
	}
	if p := e.devices[device]; p != nil {
		p.normal[key] = struct{}{}
		p.restart(key)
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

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

	"github.com/trick77/homeguard/internal/owndns"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/homeguard/internal/vpnapi"
)

// aboutSight says whether signals of this kind are about what can be seen of a device, not about danger: they are
// raised while it learns too, are never rated, look up no domain and join no incident. Their subject is a provider's id.
func aboutSight(kind string) bool { return kind == store.SignalBypass || kind == store.SignalVPN }

// whileLearning says whether signals of this kind are raised on a learning device too, instead of becoming normal for it.
// What a frozen device was refused is no habit; one that a backup restored may still be learning. Nor is a bypass or a
// VPN: whoever asks elsewhere is not seen here, however long it has done so. A domain_burst needs no profile, and learned
// it would keep the device silent from then on.
func whileLearning(kind string) bool {
	return kind == store.SignalFrozen || kind == store.SignalDomainBurst || aboutSight(kind)
}

const (
	candidateBuffer = 256
	askEvery        = 5 * time.Second
	asksPerDay      = 200
	// keyAgeAsks is the setting that counts a day's questions: "yyyymmdd n". The answers cannot tell, they hold only the
	// last question of each domain.
	keyAgeAsks = "behaviour_age_asks"
	// ageStandsFor is how long a known registration date stands: a domain can lapse and be registered anew.
	ageStandsFor = 90 * day
	// requeueEvery is how often the open signals are looked through for a domain of unknown age.
	requeueEvery = 5 * time.Minute
	// dismissedFor is how long a frozen signal stays dismissed. Closed signals are kept longer than that.
	dismissedFor = 7 * day
	maxErrorText = 200

	maxDeviceText = store.MaxTwinLabel
	maxNameText   = 253 // a whole domain name
	maxLines      = 10  // of a message
)

// detail is what a signal was raised for, stored as its JSON.
type detail struct {
	Count      int      `json:"count,omitempty"`
	Usual      int      `json:"usual,omitempty"` // of a domain_burst: what Count is at most in the device's busy hours
	IntervalS  int64    `json:"interval_s,omitempty"`
	Examples   []string `json:"examples,omitempty"`
	Registered string   `json:"registered,omitempty"` // yyyy-mm-dd
	Refused    bool     `json:"refused,omitempty"`    // of a bypass: DNS had to stay here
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
		// Not within how long: the calls may have paused for hours in between.
		return fmt.Sprintf("Asked for %s %d times, regularly every %s.", subject, d.Count,
			strings.TrimPrefix(span(d.IntervalS), "1 "))
	case store.SignalDomainBurst:
		if d.Count == 0 {
			return "Asked for far more different domains than usual."
		}
		text := fmt.Sprintf("Asked for %d different domains within %s", d.Count, span(int64(DomainBurstWindow.Seconds())))
		text += suchAs(d.Examples, clean) + "."
		if d.Usual > 0 {
			text += fmt.Sprintf(" Even when busy, it usually asks for no more than about %d.", d.Usual)
		}
		return text
	case store.SignalNXBurst:
		if d.Count == 0 {
			return "Asked for many names that do not exist."
		}
		return fmt.Sprintf("Asked for %d names that do not exist within %s", d.Count, span(int64(NXBurstWindow.Seconds()))) +
			suchAs(d.Examples, clean) + "."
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
	case store.SignalFrozen:
		return fmt.Sprintf("Asked for %s, outside its frozen profile, and was refused.", subject)
	case store.SignalBypass:
		return bypassReason(subject, d.Refused)
	case store.SignalVPN:
		name := subject
		if p, ok := vpnapi.ByID(subject); ok {
			name = p.Name
		}
		return fmt.Sprintf("Looks up %s's app servers: it may use this VPN, and then its lookups go past this server.", name)
	}
	return "Behaved unusually."
}

func suchAs(examples []string, clean func(string) string) string {
	if len(examples) == 0 {
		return ""
	}
	names := make([]string, len(examples))
	for i, n := range examples {
		names[i] = clean(n)
	}
	return ", such as " + strings.Join(names, ", ")
}

// bypassReason is the sentence of a bypass; id is the provider's, an unknown one stands for its name.
func bypassReason(id string, refused bool) string {
	name := id
	if p, ok := owndns.ByID(id); ok {
		name = p.Name
	}
	if refused {
		return fmt.Sprintf("Tried to reach %s's encrypted DNS and was refused.", name)
	}
	return fmt.Sprintf("Looks up %s's encrypted DNS: it may ask its questions there, past this server.", name)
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
// open incident. That is no load: every detector starts over after a hit, so a repeat is a whole new burst or run, and
// what every query would repeat comes through hitHourly.
func (e *Engine) hit(ctx context.Context, p *profile, kind, subject string, d detail, at time.Time) (*signal, error) {
	key, ts := normalKey{kind, subject}, at.UnixMilli()
	if p.learning() && !whileLearning(kind) {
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
	s, err := scanSignal(e.opt.DB.QueryRowContext(ctx, `UPDATE signal SET count = count + 1,
		last_seen = max(last_seen, ?), detail = ?
		WHERE id = (SELECT s.id FROM signal s JOIN incident i ON i.id = s.incident_id
			WHERE s.device_id = ? AND s.kind = ? AND s.subject = ? AND s.state = ? AND i.kind = ? AND i.state = ?
			ORDER BY s.id DESC LIMIT 1) RETURNING `+signalColumns,
		ts, string(raw), p.id, kind, subject, store.SignalEscalated, store.IncidentKindBehaviour, store.IncidentOpen))
	if err == nil {
		return &s, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("repeat %s: %w", kind, err)
	}
	if kind == store.SignalFrozen {
		if quiet, err := e.dismissedLately(ctx, p.id, key); err != nil || quiet {
			return nil, err
		}
	}
	// Without a model there is nothing to wait for, a young domain is never damped, and a bypass or a VPN is never rated.
	counted := sql.NullInt64{Int64: e.opt.Now().UnixMilli(),
		Valid: e.opt.Verdict == nil || kind == store.SignalYoungDestination || aboutSight(kind)}
	s, err = scanSignal(e.opt.DB.QueryRowContext(ctx, `INSERT INTO signal
		(device_id, kind, subject, detail, state, first_seen, last_seen, counted_at)
		SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7 WHERE EXISTS (SELECT 1 FROM device WHERE id = ?1)
		ON CONFLICT (device_id, kind, subject) WHERE state = 'open' DO UPDATE SET count = count + 1,
		last_seen = max(last_seen, excluded.last_seen), detail = excluded.detail
		RETURNING `+signalColumns, p.id, kind, subject, string(raw), store.SignalOpen, ts, counted))
	if errors.Is(err, sql.ErrNoRows) {
		delete(e.devices, p.id) // the device was deleted meanwhile
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("raise %s: %w", kind, err)
	}
	return &s, nil
}

// dismissedLately says whether the owner dismissed a signal of this kind within dismissedFor.
func (e *Engine) dismissedLately(ctx context.Context, device int64, key normalKey) (bool, error) {
	var lately bool
	if err := e.opt.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM signal
		WHERE device_id = ? AND kind = ? AND subject = ? AND state = ? AND closed_at > ?)`, device, key.kind, key.subject,
		store.SignalDismissed, e.opt.Now().Add(-dismissedFor).UnixMilli()).Scan(&lately); err != nil {
		return false, fmt.Errorf("look for a dismissed %s: %w", key.kind, err)
	}
	return lately, nil
}

// follow does what a signal entails, a new or a repeated one. Failures are logged: the signal itself is stored.
func (e *Engine) follow(ctx context.Context, s signal) {
	if aboutSight(s.kind) {
		return // the digest tells of it: it has no domain to look up, and joins no incident
	}
	if s.count == 1 && s.subject != "" && s.kind != store.SignalYoungDestination {
		e.queueAge(ctx, s.subject)
	}
	if s.counted {
		e.addUp(ctx, s)
		return
	}
	nudge(e.recount) // whatever becomes of its verdict, it counts in time
	if s.count == 1 && !e.queueVerdict(s.id) {
		if err := e.count(ctx, s.id); err != nil {
			e.opt.Log.Warn("counting a signal without a verdict failed", logging.Err(err))
		}
	}
}

// addUp is escalate for a caller that has nobody to tell of a failure.
func (e *Engine) addUp(ctx context.Context, s signal) {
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
	return selectAll(ctx, e.opt.DB, func(rows *sql.Rows) (d string, err error) { return d, rows.Scan(&d) },
		`SELECT s.subject FROM signal s LEFT JOIN domain_age a ON a.domain = s.subject
		WHERE s.state = ? AND s.subject <> '' AND s.kind NOT IN (?, ?, ?) AND (a.domain IS NULL OR abs(? - a.checked_at) >=
			CASE WHEN a.registered_at IS NOT NULL THEN ? WHEN a.failures <= 0 THEN ? WHEN a.failures = 1 THEN ?
				WHEN a.failures = 2 THEN ? WHEN a.failures = 3 THEN ? ELSE ? END)
		GROUP BY s.subject ORDER BY min(s.first_seen) LIMIT ?`,
		store.SignalOpen, store.SignalYoungDestination, store.SignalBypass, store.SignalVPN,
		e.opt.Now().UnixMilli(), ageStandsFor.Milliseconds(), askAgainAfter(0).Milliseconds(), askAgainAfter(1).Milliseconds(),
		askAgainAfter(2).Milliseconds(), askAgainAfter(3).Milliseconds(), askAgainAfter(4).Milliseconds(),
		candidateBuffer)
}

// askAgainAfter is how long an answer without a date stands, after that many failures in a row; 0: the registry does
// not know the domain. A registry is often back soon, and until then a young domain raises no alarm.
func askAgainAfter(failures int) time.Duration {
	switch failures {
	case 1:
		return 10 * time.Minute
	case 2:
		return time.Hour
	case 3:
		return 6 * time.Hour
	}
	return day
}

// escalate counts a signal on the device's open behaviour incident, or opens one when the recent signals add up. After
// a failure they stay open, the next signal of the device tries again.
func (e *Engine) escalate(ctx context.Context, s signal) error {
	incident, opened, err := e.intoIncident(ctx, s)
	if err != nil || incident == 0 {
		return err
	}
	e.wake()
	if opened {
		e.queueExplanation(incident)
	}
	return nil
}

// intoIncident queues the message and marks its signals, all or nothing: no signal is told twice. It returns the
// incident, 0 when the signals do not add up, and whether it is a new one.
func (e *Engine) intoIncident(ctx context.Context, s signal) (incident int64, opened bool, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	settings, err := e.currentLocked(ctx)
	if err != nil {
		return 0, false, err
	}
	err = e.tx(ctx, "escalate signals", func(tx *sql.Tx) error {
		picked, ongoing, err := pick(ctx, tx, s, For(settings.Sensitivity))
		if err != nil || len(picked) == 0 {
			return err
		}
		opened = !ongoing
		device, err := deviceName(ctx, tx, s.deviceID)
		if err != nil {
			return fmt.Errorf("read device name: %w", err)
		}
		text, err := incidentText(ctx, tx, picked)
		if err != nil {
			return fmt.Errorf("read what was told: %w", err)
		}
		var queued bool
		incident, queued, err = e.opt.OpenIncident(ctx, tx, s.deviceID, "Unusual behaviour on "+device, text,
			time.UnixMilli(s.last))
		if err != nil {
			return err
		}
		now := e.opt.Now().UnixMilli()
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
	if err != nil {
		return 0, false, err
	}
	return incident, opened, nil
}

// incidentText lists the signals no message told of yet. The others are only counted: a signal is in one message at most.
func incidentText(ctx context.Context, tx *sql.Tx, picked []signal) (string, error) {
	var lines []string
	earlier := 0
	for _, o := range picked {
		var told bool
		if err := tx.QueryRowContext(ctx, `SELECT digested_at IS NOT NULL FROM signal WHERE id = ?`, o.id).
			Scan(&told); err != nil {
			return "", err
		}
		switch {
		case !told:
			lines = append(lines, plainReason(o))
		case o.state == store.SignalOpen: // one of the incident already is nothing more, it only came again
			earlier++
		}
	}
	if len(lines) == 0 {
		return "What an earlier message told of goes on.", nil
	}
	text := body(lines)
	if earlier > 0 {
		text += fmt.Sprintf("\nand %d more from an earlier daily summary", earlier)
	}
	return text, nil
}

// pick returns the signals that go into an incident because of s, none when they do not add up, and whether one is open.
// A bypass or a VPN never does: it is about what can be seen, not about danger.
func pick(ctx context.Context, tx *sql.Tx, s signal, th Thresholds) (picked []signal, ongoing bool, err error) {
	var inside bool // s is part of the open one
	if err := tx.QueryRowContext(ctx, `SELECT count(*) > 0,
		count(*) FILTER (WHERE EXISTS (SELECT 1 FROM signal WHERE id = ?1 AND state = ?2 AND incident_id = i.id)) > 0
		FROM incident i WHERE device_id = ?3 AND kind = ?4 AND state = ?5`, s.id, store.SignalEscalated, s.deviceID,
		store.IncidentKindBehaviour, store.IncidentOpen).Scan(&ongoing, &inside); err != nil {
		return nil, false, fmt.Errorf("look for an open incident: %w", err)
	}
	open, err := selectAll(ctx, tx, func(rows *sql.Rows) (signal, error) { return scanSignal(rows) },
		`SELECT `+signalColumns+` FROM signal WHERE device_id = ? AND state = ? AND counted_at IS NOT NULL AND damped = 0
		AND kind NOT IN (?, ?) ORDER BY first_seen, id`, s.deviceID, store.SignalOpen, store.SignalBypass, store.SignalVPN)
	if err != nil {
		return nil, false, fmt.Errorf("read open signals: %w", err)
	}
	if s.state == store.SignalEscalated {
		if !inside {
			return nil, ongoing, nil // the owner dealt with it meanwhile
		}
		picked = append(picked, s)
	} else if !slices.ContainsFunc(open, func(o signal) bool { return o.id == s.id }) {
		return nil, ongoing, nil // closed, taken into an incident, or damped
	}
	// Also beside an open incident: what an earlier try could not write stayed open.
	for _, o := range open {
		// Either may be the later one: a signal counts long after it was seen when its damping is lifted.
		apart := time.Duration(max(s.last-o.last, o.last-s.last)) * time.Millisecond
		// A young domain takes along what it was looked up for, however old: the age may be known days later.
		if apart <= EscalationWindow || s.kind == store.SignalYoungDestination && o.subject == s.subject {
			picked = append(picked, o)
		}
	}
	if ongoing {
		return picked, true, nil
	}
	kinds := make([]string, len(picked))
	for i, o := range picked {
		kinds[i] = o.kind
	}
	if !Escalates(kinds, th) {
		return nil, false, nil
	}
	return picked, false, nil
}

func deviceName(ctx context.Context, tx *sql.Tx, id int64) (string, error) {
	var name, ip string
	err := tx.QueryRowContext(ctx, `SELECT `+store.DeviceLabel+`, `+store.DeviceAddr+` FROM device d WHERE id = ?`, id).
		Scan(&name, &ip)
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
	today := e.date(now, 0)
	asked, err := e.ageAsks(ctx, today)
	if err != nil {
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
	text, failures := "", 0
	if askErr != nil {
		text, failures = notify.Plain(askErr.Error(), maxErrorText), 1
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	err = e.tx(ctx, "store a registration date", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO domain_age (domain, registered_at, checked_at, error, failures)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT (domain) DO UPDATE SET registered_at = excluded.registered_at,
			checked_at = excluded.checked_at, error = excluded.error,
			failures = iif(excluded.failures = 0, 0, domain_age.failures + 1)`, domain,
			sql.NullInt64{Int64: at.UnixMilli(), Valid: reg.known}, now.UnixMilli(), text, failures); err != nil {
			return err
		}
		return setSetting(ctx, tx, keyAgeAsks, fmt.Sprintf("%d %d", today, asked+1))
	})
	return reg, errors.Join(askErr, err)
}

// ageAsks returns how many registration dates were asked for on a day, yyyymmdd.
func (e *Engine) ageAsks(ctx context.Context, day int) (int, error) {
	value, err := e.setting(ctx, keyAgeAsks)
	if err != nil {
		return 0, fmt.Errorf("read the day's questions: %w", err)
	}
	var on, n int
	_, _ = fmt.Sscanf(value, "%d %d", &on, &n) // nothing there: another day
	if on != day {
		return 0, nil
	}
	return n, nil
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
		WHERE s.subject = ?1 AND s.state = ?2 AND s.subject <> '' AND s.kind NOT IN (?3, ?4, ?5) AND NOT EXISTS (SELECT 1 FROM signal y
			WHERE y.device_id = s.device_id AND y.kind = ?3 AND y.subject = ?1 AND y.last_seen >= s.first_seen)
		ORDER BY s.device_id`, domain, store.SignalOpen, store.SignalYoungDestination, store.SignalBypass, store.SignalVPN)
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
		at       sql.NullInt64
		checked  int64
		failures int
	)
	err = e.opt.DB.QueryRowContext(ctx, `SELECT registered_at, checked_at, failures FROM domain_age WHERE domain = ?`,
		domain).Scan(&at, &checked, &failures)
	if errors.Is(err, sql.ErrNoRows) {
		return registration{}, false, nil
	}
	if err != nil {
		return registration{}, false, err
	}
	stands := askAgainAfter(failures)
	if at.Valid {
		reg, stands = registration{at: time.UnixMilli(at.Int64), known: true}, ageStandsFor
	}
	if e.opt.Now().Sub(time.UnixMilli(checked)).Abs() >= stands {
		return registration{}, false, nil
	}
	return reg, true, nil
}

// raiseYoung raises young_destination next to the open signals about a domain, if it is young. If not, those that waited
// for its date to be damped are.
func (e *Engine) raiseYoung(ctx context.Context, domain string, registered time.Time) error {
	raised, lifted, err := e.young(ctx, domain, registered)
	for _, s := range raised {
		e.follow(ctx, s)
	}
	for _, s := range lifted { // those that did not join a raised one
		e.addUp(ctx, s)
	}
	return err
}

// young returns the signals it raised and those that count because of it, also next to an error; none for an old domain.
func (e *Engine) young(ctx context.Context, domain string, registered time.Time) (raised, lifted []signal, err error) {
	e.mu.Lock() // no action closes a signal in between
	defer e.mu.Unlock()
	settings, err := e.currentLocked(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := e.opt.Now()
	if !Young(registered, now, For(settings.Sensitivity)) {
		return nil, nil, e.dampWaiting(ctx, domain)
	}
	devices, err := e.devicesWithoutAge(ctx, domain)
	if err != nil {
		return nil, nil, err
	}
	// First: a failure behind it leaves a signal that counts, not a young domain that is damped.
	if lifted, err = e.liftDamping(ctx, domain); err != nil {
		return nil, nil, fmt.Errorf("lift damping: %w", err)
	}
	for _, id := range devices {
		p, err := e.profile(ctx, id)
		if err != nil {
			return raised, lifted, err
		}
		if p == nil {
			continue
		}
		s, err := e.hit(ctx, p, store.SignalYoungDestination, domain,
			detail{Registered: registered.UTC().Format(time.DateOnly)}, now)
		if err != nil {
			return raised, lifted, err
		}
		if s != nil {
			raised = append(raised, *s)
		}
	}
	return raised, lifted, nil
}

// Dismiss closes an open signal; the same behaviour raises another one, a beacon only after a whole new run, a
// domain_burst once this one is over, what a
// frozen device is refused only after dismissedFor: it keeps asking.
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

// restart forgets the calls collected since a beacon was found, and when hitHourly let one through: after the owner's
// word the next one counts. A signal expires long after beaconAge, there is none to forget then. Of a
// domain_burst once it is over: its window stays full for minutes, the same one would be back at once.
func (p *profile) restart(key normalKey) {
	if key.kind == store.SignalDomainBurst {
		p.burst.closed = true
		return
	}
	delete(p.repeats, key)
	if key.kind == store.SignalBeacon {
		delete(p.beacons, key.subject)
	}
}

// MarkNormal declares what a signal stands for normal on its device: it closes the signal, also one that is part of an
// incident, and raises none any more. For what a frozen device was refused it is AllowFrozen that sees to it.
func (e *Engine) MarkNormal(ctx context.Context, signalID int64) error {
	if err := e.allowFrozen(ctx, signalID); err != nil {
		return err
	}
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
		// A frozen one would outlast the domain's place among the device's: taken from there, it is to raise a signal again.
		if key.kind != store.SignalFrozen {
			if _, err := tx.ExecContext(ctx, `INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
				VALUES (?1, ?2, ?3, ?4, ?5, ?5) ON CONFLICT (device_id, kind, subject) DO UPDATE SET
				created_at = CASE source WHEN excluded.source THEN created_at ELSE excluded.created_at END,
				source = excluded.source, last_seen = max(last_seen, excluded.last_seen)`,
				device, key.kind, key.subject, store.NormalOwner, now); err != nil {
				return err
			}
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
		if key.kind != store.SignalFrozen {
			p.normal[key] = struct{}{}
		}
		p.restart(key)
	}
	return nil
}

// allowFrozen lets the device ask for the domain of a frozen signal, if it still is frozen. Without mu held: whoever
// changes a frozen device may be waiting for it.
func (e *Engine) allowFrozen(ctx context.Context, signalID int64) error {
	if e.opt.AllowFrozen == nil {
		return nil
	}
	var (
		device int64
		domain string
	)
	err := e.opt.DB.QueryRowContext(ctx, `SELECT s.device_id, s.subject FROM signal s JOIN device d ON d.id = s.device_id
		WHERE s.id = ? AND s.kind = ? AND d.frozen_at IS NOT NULL`, signalID, store.SignalFrozen).Scan(&device, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("mark signal as normal: %w", err)
	}
	return e.opt.AllowFrozen(ctx, device, domain)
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
		delete(p.repeats, key)
	}
	return nil
}

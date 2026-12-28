// Package incident turns queries for threats into incidents, one per device and name, and a device's suspicious
// behaviour into one per device, and notifies the configured channels about them. Ads never raise one.
package incident

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/sealbox"
	"github.com/trick77/homeguard/internal/store"
)

const (
	queueSize = 1024
	// renotifyAfter keeps a device that asks every minute from sending a message every minute.
	renotifyAfter = 6 * time.Hour
	// staleAfter is the least age of a stale list, see Tracker.staleAge.
	staleAfter    = 3 * 24 * time.Hour
	staleInterval = time.Hour
	// firstStaleCheck is the wait after the start: after days without power every list looks stale until its download,
	// which starts now too, has run.
	firstStaleCheck = 15 * time.Minute
	// drainTimeout bounds the work on threats still queued at shutdown.
	drainTimeout  = 5 * time.Second
	handleTimeout = 10 * time.Second // of one attempt at one threat

	maxDeviceText = 64
	maxNameText   = 253 // a whole domain name
	timeFormat    = "2006-01-02 15:04 MST"
)

// retryPauses are the waits before a threat that could not be recorded is tried again. Short: the next ones queue.
var retryPauses = []time.Duration{250 * time.Millisecond, time.Second, 3 * time.Second}

// ErrNotFound is an incident, device or channel that does not exist.
var ErrNotFound = errors.New("not found")

// ErrNoIndicator is the answer to allowing a behaviour incident: it is about no name that a rule could allow.
var ErrNoIndicator = errors.New("incident has no name to allow")

var errKey = errors.New("the channel key has to be 32 bytes")

// Options configures a Tracker.
type Options struct {
	DB  *sql.DB
	Log *slog.Logger
	// Device returns the device of an address.
	Device func(ctx context.Context, ip netip.Addr, at time.Time) (int64, error)
	// Key encrypts the channel URLs, 32 bytes.
	Key []byte
	// Send sends m to a channel URL, nil for notify.
	Send func(ctx context.Context, url string, m notify.Message) error
	// RulesChanged is called after Allow wrote a rule, so that the caller reloads the filter. May be nil.
	RulesChanged func()
	// Refresh is how often the lists are downloaded: none is stale before that.
	Refresh time.Duration
	Now     func() time.Time // nil for time.Now
}

// Tracker is an event.Recorder. Safe for concurrent use.
type Tracker struct {
	opt     Options
	box     sealbox.Box // of the channel URLs: they hold credentials
	queue   chan event.Event
	pauses  []time.Duration
	grace   time.Duration // of the drain
	wake    chan struct{} // tells the delivery loop that there is something new
	unsaved *outcome      // belongs to deliverNext

	mu          sync.Mutex // never held over anything slow, Record takes it
	dropped     uint64
	lastDropped time.Time
}

var _ event.Recorder = (*Tracker)(nil)

// New returns a Tracker that does nothing until Run.
func New(o Options) (*Tracker, error) {
	b, err := sealbox.New(o.Key)
	if err != nil {
		return nil, errKey
	}
	if o.Send == nil {
		o.Send = sendNotify
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Tracker{
		opt: o, box: b, queue: make(chan event.Event, queueSize), pauses: retryPauses, grace: drainTimeout,
		wake: make(chan struct{}, 1),
	}, nil
}

// Record queues a threat for Run, blocked or let through by the pause, and ignores every other event. With a full queue
// the event is dropped: the caller is answering a DNS query.
func (t *Tracker) Record(e event.Event) {
	if e.Result != event.ThreatBlocked && e.Passed != event.ThreatBlocked {
		return
	}
	select {
	case t.queue <- e:
	default:
		t.drop(1) // logged by Run, a line per event would only add to the load
	}
}

// Dropped returns how many threats were lost, to a full queue, a database that kept failing or a shutdown, and when
// the last one was.
func (t *Tracker) Dropped() (total uint64, last time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dropped, t.lastDropped
}

func (t *Tracker) drop(n int) {
	now := t.opt.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dropped += uint64(max(n, 0))
	t.lastDropped = now
}

// Run handles recorded threats, sends due notifications and looks for stale lists until ctx ends. The threats queued
// by then are still handled, their notifications go out after the next start.
func (t *Tracker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { t.deliverLoop(ctx) })

	stale := time.NewTicker(firstStaleCheck)
	defer stale.Stop()
	var logged uint64
	logDropped := func() {
		if n, _ := t.Dropped(); n != logged {
			t.opt.Log.Warn("threats dropped, incidents may be missing", "dropped", n-logged)
			logged = n
		}
	}
	defer logDropped()
	for {
		select {
		case <-ctx.Done():
			t.drain(ctx)
			return
		case e := <-t.queue:
			// Taken from the queue already, a shutdown in between would lose it.
			if !t.track(ctx, context.WithoutCancel(ctx), e) {
				t.drain(ctx, e)
				return
			}
			if len(t.queue) == 0 {
				logDropped()
			}
		case <-stale.C:
			stale.Reset(staleInterval)
			logDropped()
			if err := t.checkStale(ctx, t.opt.Now()); err != nil && ctx.Err() == nil {
				t.opt.Log.Error("looking for stale lists failed", logging.Err(err))
			}
		}
	}
}

// drain handles left and what is queued, and counts what it has no time for.
func (t *Tracker) drain(ctx context.Context, left ...event.Event) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), t.grace)
	defer cancel()
	for events := append(left, t.queued()...); len(events) > 0; events = t.queued() {
		for i, e := range events {
			if ctx.Err() != nil || !t.track(ctx, ctx, e) {
				t.drop(len(events) - i + len(t.queued()))
				return
			}
		}
	}
}

// queued empties the queue.
func (t *Tracker) queued() []event.Event {
	var out []event.Event
	for range len(t.queue) {
		out = append(out, <-t.queue)
	}
	return out
}

// track handles e, with a few more attempts when that fails: the database may only be busy. It counts e as dropped
// when it gives up. false: ctx ended before that, e is the caller's again. work is the context of an attempt.
func (t *Tracker) track(ctx, work context.Context, e event.Event) bool {
	for i := 0; ; i++ {
		err := t.attempt(work, e)
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if i == len(t.pauses) {
			t.drop(1)
			t.opt.Log.Error("recording a threat failed", logging.Err(err))
			return true
		}
		t.opt.Log.Debug("recording a threat failed, trying again", logging.Err(err))
		select {
		case <-ctx.Done():
			return false
		case <-time.After(t.pauses[i]):
		}
	}
}

func (t *Tracker) attempt(ctx context.Context, e event.Event) error {
	ctx, cancel := context.WithTimeout(ctx, handleTimeout)
	defer cancel()
	return t.handle(ctx, e, t.opt.Now())
}

// handle counts a threat on the open incident of its device and indicator, or opens one, and queues the notification.
func (t *Tracker) handle(ctx context.Context, e event.Event, now time.Time) error {
	at := e.Time
	if at.IsZero() {
		at = now
	}
	deviceID, err := t.opt.Device(ctx, e.Client, at)
	if err != nil {
		return fmt.Errorf("find device: %w", err)
	}
	indicator := e.Rule
	if indicator == "" {
		indicator = e.Name
	}
	var queued int64
	err = t.tx(ctx, "track incident", func(tx *sql.Tx) error {
		var allowed bool
		// Queued before Allow, handled after it: it must not open the incident again. Nor one the device's own policy allows.
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM rule WHERE domain = ? AND action = ?
			AND (policy_id IS NULL OR policy_id = coalesce((SELECT policy_id FROM device WHERE id = ?), ?)))`,
			indicator, store.ActionAllow, deviceID, filter.DefaultPolicy).Scan(&allowed); err != nil || allowed {
			return err
		}
		_, queued, err = trackHit(ctx, tx, hit{
			deviceID: deviceID, kind: store.IncidentKindList, indicator: indicator, listID: e.ListID, at: at,
			passed: e.Passed == event.ThreatBlocked,
		}, now, func(name string) (string, string) {
			// Devices choose their names themselves, and the asked name is the attacker's.
			device := notify.Plain(name, maxDeviceText)
			if device == "" {
				device = e.Client.String()
			}
			title, body := "Threat blocked on ", "%s asked for %s at %s. The name is on a threat list and was blocked."
			if e.Passed == event.ThreatBlocked {
				title = "Threat not blocked on "
				body = "%s asked for %s at %s. The name is on a threat list. It was not blocked: blocking was paused."
			}
			return title + device,
				fmt.Sprintf(body, device, notify.Plain(e.Name, maxNameText), at.Local().Format(timeFormat))
		})
		return err
	})
	if err == nil && queued > 0 {
		t.wakeDelivery()
	}
	return err
}

// hit is one thing to count on an incident.
type hit struct {
	deviceID        int64
	kind, indicator string
	listID          int64 // 0 is none
	at              time.Time
	passed          bool // a pause let it through
}

// trackHit counts h on the open incident of its device and indicator, or opens one, and queues the notification that
// message makes from the device's stored name, unless the device is muted or was notified lately: about the indicator,
// or for behaviour about the same open incident. A notification that said "blocked" does not count for a hit that
// passed: the owner believes the device is safe.
// It returns the incident and the number of queued deliveries: the caller wakes the delivery loop after the commit.
func trackHit(ctx context.Context, tx *sql.Tx, h hit, now time.Time, message func(name string) (title, body string)) (id, queued int64, err error) {
	var (
		name            string
		muted, notified sql.NullInt64
		notifiedPassed  bool
	)
	// All behaviour incidents of a device share one indicator: a resolved one says nothing about the next.
	err = tx.QueryRowContext(ctx, `SELECT d.name, d.muted_until, i.notified_at, coalesce(i.notified_passed, 0)
		FROM device d LEFT JOIN incident i ON i.id = (SELECT id FROM incident
			WHERE device_id = d.id AND indicator = ? AND (? <> ? OR state = ?) AND notified_at IS NOT NULL
			ORDER BY notified_at DESC, id DESC LIMIT 1)
		WHERE d.id = ?`, h.indicator, h.kind, store.IncidentKindBehaviour, store.IncidentOpen, h.deviceID).
		Scan(&name, &muted, &notified, &notifiedPassed)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrNotFound
	}
	if err != nil {
		return 0, 0, err
	}
	if err := tx.QueryRowContext(ctx, `INSERT INTO incident
		(device_id, kind, indicator, list_id, class, state, count, first_seen, last_seen, passed_at)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?7, ?8)
		ON CONFLICT (device_id, indicator) WHERE state = 'open'
		DO UPDATE SET count = count + 1, last_seen = max(last_seen, excluded.last_seen),
			passed_at = max(coalesce(passed_at, excluded.passed_at), coalesce(excluded.passed_at, passed_at))
		RETURNING id`,
		h.deviceID, h.kind, h.indicator, sql.NullInt64{Int64: h.listID, Valid: h.listID != 0}, store.ClassThreat,
		store.IncidentOpen, h.at.UnixMilli(), sql.NullInt64{Int64: h.at.UnixMilli(), Valid: h.passed}).
		Scan(&id); err != nil {
		return 0, 0, err
	}
	if muted.Valid && muted.Int64 > now.UnixMilli() {
		return id, 0, nil
	}
	// Abs: after the clock was set back, a time far in the future must not silence the device until then.
	lately := notified.Valid && now.Sub(time.UnixMilli(notified.Int64)).Abs() < renotifyAfter
	if lately && (notifiedPassed || !h.passed) {
		return id, 0, nil
	}
	title, body := message(name)
	queued, err = queueDeliveries(ctx, tx, store.DeliveryIncident, id, title, body, now)
	if err != nil || queued == 0 {
		return id, 0, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE incident SET notified_at = ?, notified_passed = ? WHERE id = ?`,
		now.UnixMilli(), h.passed, id)
	return id, queued, err
}

// staleAge is the age at which a list counts as stale: with a day to spare after the next download was due.
func (t *Tracker) staleAge() time.Duration { return max(staleAfter, t.opt.Refresh+24*time.Hour) }

// checkStale notifies once about every list in use that stopped updating. Never loaded ones are left out: the user
// just added them and sees their error. Without an enabled channel a list stays unnotified, so that one added later is
// told on the next check.
func (t *Tracker) checkStale(ctx context.Context, now time.Time) error {
	age := t.staleAge()
	cutoff := now.Add(-age).UnixMilli()
	var queued int64
	err := t.tx(ctx, "check stale lists", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE list SET stale_notified = 0
			WHERE stale_notified = 1 AND updated_at >= ?`, cutoff); err != nil {
			return err
		}
		stale, err := staleLists(ctx, tx, cutoff)
		if err != nil {
			return err
		}
		for _, l := range stale {
			n, err := queueDeliveries(ctx, tx, store.DeliveryStaleList, nil,
				fmt.Sprintf("A blocklist has not updated for %d days", age/(24*time.Hour)),
				fmt.Sprintf("The list from %s last updated on %s. Its last copy stays in use.",
					host(l.url), time.UnixMilli(l.updated).Format(timeFormat)), now)
			if err != nil {
				return err
			}
			if n == 0 {
				continue
			}
			queued += n
			if _, err := tx.ExecContext(ctx, `UPDATE list SET stale_notified = 1 WHERE id = ?`, l.id); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && queued > 0 {
		t.wakeDelivery()
	}
	return err
}

// staleLists leaves out pasted lists: they have no URL and are never downloaded.
func staleLists(ctx context.Context, tx *sql.Tx, cutoff int64) ([]staleList, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, url, updated_at FROM list
		WHERE enabled = 1 AND stale_notified = 0 AND updated_at < ? AND url IS NOT NULL ORDER BY id`, cutoff)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []staleList
	for rows.Next() {
		var l staleList
		if err := rows.Scan(&l.id, &l.url, &l.updated); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// host is all of a list's URL that goes into a message: the rest can hold a paid list's key.
func host(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return "an unknown host"
	}
	return notify.Plain(u.Hostname(), maxNameText)
}

// Resolve closes an incident; the next hit opens a new one. Resolving it again changes nothing.
func (t *Tracker) Resolve(ctx context.Context, id int64) error {
	return t.tx(ctx, "resolve incident", func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE incident SET state = ?, resolved_at = coalesce(resolved_at, ?)
			WHERE id = ?`, store.IncidentResolved, t.opt.Now().UnixMilli(), id)); err != nil {
			return err
		}
		return dropDeliveries(ctx, tx, "incident resolved", id, nil, nil)
	})
}

// dropDeliveries gives up the pending deliveries of the incidents with this id, indicator or device, nil matches none:
// a channel that was down for hours would bring them after the owner dealt with it.
func dropDeliveries(ctx context.Context, tx *sql.Tx, why string, id, indicator, deviceID any) error {
	_, err := tx.ExecContext(ctx, `UPDATE delivery SET state = ?, error = ? WHERE state = ? AND incident_id IN
		(SELECT id FROM incident WHERE id = ? OR indicator = ? OR device_id = ?)`,
		store.DeliveryFailed, why, store.DeliveryPending, id, indicator, deviceID)
	return err
}

// Allow writes an allow rule for an incident's indicator, one that counts for every policy, and closes the open
// incidents about it on every device. A behaviour incident is ErrNoIndicator.
func (t *Tracker) Allow(ctx context.Context, id int64) error {
	err := t.tx(ctx, "allow incident", func(tx *sql.Tx) error {
		var kind, indicator string
		err := tx.QueryRowContext(ctx, `SELECT kind, indicator FROM incident WHERE id = ?`, id).Scan(&kind, &indicator)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if kind == store.IncidentKindBehaviour {
			return ErrNoIndicator
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO rule (domain, action) VALUES (?, ?)
			ON CONFLICT (coalesce(policy_id, 0), domain) DO UPDATE SET action = excluded.action`,
			indicator, store.ActionAllow); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE incident SET state = ?, resolved_at = ? WHERE indicator = ? AND state = ?`,
			store.IncidentResolved, t.opt.Now().UnixMilli(), indicator, store.IncidentOpen); err != nil {
			return err
		}
		return dropDeliveries(ctx, tx, "name allowed", nil, indicator, nil)
	})
	if err == nil && t.opt.RulesChanged != nil {
		t.opt.RulesChanged()
	}
	return err
}

// Mute stops notifications about a device for d, 0 starts them again. Its incidents are counted all the same.
func (t *Tracker) Mute(ctx context.Context, deviceID int64, d time.Duration) error {
	until := sql.NullInt64{Int64: t.opt.Now().Add(d).UnixMilli(), Valid: d > 0}
	return t.tx(ctx, "mute device", func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE device SET muted_until = ? WHERE id = ?`, until, deviceID)); err != nil {
			return err
		}
		if !until.Valid {
			return nil
		}
		return dropDeliveries(ctx, tx, "device muted", nil, nil, deviceID)
	})
}

// tx runs f in a transaction, what names it in the error.
func (t *Tracker) tx(ctx context.Context, what string, f func(*sql.Tx) error) error {
	tx, err := t.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after the commit
	if err := f(tx); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

// affected is ErrNotFound for a statement that matched no row.
func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

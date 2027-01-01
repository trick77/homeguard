package behaviour

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/store"
)

const (
	verdictBuffer = 256
	// verdictWait is how long a signal waits for its verdict before it counts all the same.
	verdictWait = 2 * time.Minute
	// countRetry is the wait after the waiting signals could not be read or written.
	countRetry = 10 * time.Second
	// rateAgainEvery is how often the signals without a verdict are looked through for one to ask about again.
	rateAgainEvery = 10 * time.Minute
	// maxTried bounds the signals, and the incidents, whose failed tries are remembered.
	maxTried   = 4096
	topDomains = 20 // of a device, told to the model

	// modelTimeout bounds the calls no signal waits for.
	modelTimeout = 2 * time.Minute
	kindEvery    = time.Minute
	// kindStandsFor is how long a guess at what a device is does.
	kindStandsFor = 30 * day
	// kindRetry keeps one device the model cannot place from using up the calls meant for the others.
	kindRetry = time.Hour

	explainBuffer = 64
	explainRetry  = 30 * time.Minute
	// explainSignals bounds what is told of one incident.
	explainSignals = 20
)

// backoff is the wait after each failed try to get an answer about one thing, the last failure is the end of it. What
// the model can never answer would use up the daily calls otherwise. Together longer than a day: a used up budget is no
// reason to give up.
type backoff [4]time.Duration

var (
	rateAgainAfter    = backoff{10 * time.Minute, time.Hour, 6 * time.Hour, day}
	explainAgainAfter = backoff{explainRetry, 3 * time.Hour, 12 * time.Hour, day}
)

// VerdictInput is all the model gets to see of a signal: no address, no name of a device, no time.
type VerdictInput struct {
	Kind, Subject string    // subject is the domain, "" for an nx_burst or a domain_burst
	Examples      []string  // names of an nx_burst, domains of a domain_burst
	Vendor        string    // "" when unknown
	DeviceKind    string    // "" when unknown
	TopDomains    []string  // the device's most asked ones, the most asked first
	Registered    time.Time // when the domain was, zero when unknown
}

// KindInput is what the model guesses the kind of a device from.
type KindInput struct {
	Vendor     string // "" when unknown
	TopDomains []string
}

// ExplainInput is what the model explains an incident from.
type ExplainInput struct {
	Vendor, DeviceKind string // "" when unknown
	Signals            []ExplainSignal
}

// signalColumns are what scanSignal reads.
const signalColumns = `id, device_id, kind, subject, detail, state, count, first_seen, last_seen,
	counted_at IS NOT NULL, damped`

func scanSignal(row interface{ Scan(dest ...any) error }) (signal, error) {
	var s signal
	err := row.Scan(&s.id, &s.deviceID, &s.kind, &s.subject, &s.detail, &s.state, &s.count, &s.first, &s.last,
		&s.counted, &s.damped)
	return s, err
}

// damps says whether a verdict may keep a signal of this kind from counting. The other kinds hold names an attacker
// picks: one could talk itself harmless. The kind alone is not enough, see storeVerdict.
func damps(kind string) bool { return kind == store.SignalNewDestination || kind == store.SignalBeacon }

// verdictLeft is how much of its wait a signal first seen at first, unix ms, has left, not positive when it is over.
func (e *Engine) verdictLeft(first int64) time.Duration {
	waited := e.opt.Now().Sub(time.UnixMilli(first))
	if waited < -verdictWait {
		return 0 // the clock was set back: do not wait until it has caught up
	}
	return min(verdictWait-waited, verdictWait)
}

// countLoop lets the signals count whose wait for a verdict is over. It knows nothing of the queue or the call in
// flight, so neither can hold a signal back, and it reads the database each time: a restart, a merged or a deleted
// device need no care.
func (e *Engine) countLoop(ctx, wctx context.Context) {
	for ctx.Err() == nil {
		wait, err := e.countDue(wctx)
		if err != nil {
			if ctx.Err() == nil {
				e.opt.Log.Warn("counting the waiting signals failed", logging.Err(err))
			}
			wait = countRetry
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-e.recount:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// countDue counts the signals that waited long enough, one after the other as they came: they add up to the same
// incidents as without a model. It returns the time until the next one.
func (e *Engine) countDue(ctx context.Context) (time.Duration, error) {
	for {
		var id, first int64
		err := e.opt.DB.QueryRowContext(ctx, `SELECT id, first_seen FROM signal WHERE state = ? AND counted_at IS NULL
			ORDER BY first_seen, id LIMIT 1`, store.SignalOpen).Scan(&id, &first)
		if errors.Is(err, sql.ErrNoRows) {
			return digestCheck, nil
		}
		if err != nil {
			return 0, fmt.Errorf("read waiting signals: %w", err)
		}
		if left := e.verdictLeft(first); e.opt.Verdict != nil && left > 0 {
			return left, nil
		}
		if err := e.count(ctx, id); err != nil {
			return 0, err
		}
	}
}

// count lets a signal count that waits for its verdict, and does what follows from it. One that counts already or was
// closed meanwhile stays as it is.
func (e *Engine) count(ctx context.Context, id int64) error {
	s, err := e.setCounted(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("count signal: %w", err)
	}
	e.addUp(ctx, s)
	return nil
}

func (e *Engine) setCounted(ctx context.Context, id int64) (signal, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return scanSignal(e.opt.DB.QueryRowContext(ctx, `UPDATE signal SET counted_at = ? WHERE id = ? AND state = ?
		AND counted_at IS NULL RETURNING `+signalColumns, e.opt.Now().UnixMilli(), id, store.SignalOpen))
}

// queueVerdict lets the model rate a new signal, false when too many wait already.
func (e *Engine) queueVerdict(id int64) bool {
	select {
	case e.unrated <- id:
		return true
	default:
		return false
	}
}

// verdictLoop lets the model rate signals, one after the other. New ones go first, they wait for it; the others only
// lack a pill.
func (e *Engine) verdictLoop(ctx, wctx context.Context) {
	if e.opt.Verdict == nil {
		return
	}
	again := time.NewTicker(rateAgainEvery)
	defer again.Stop()
	var (
		backlog []int64
		after   int64 // where the backlog starts next time
		failed  bool  // one of it did, so after is set
		tried   = tries{}
	)
	load := func() {
		ids, err := e.backlog(ctx, after)
		if err == nil {
			tried.keep(ids)
			ids = slices.DeleteFunc(ids, func(id int64) bool { return !tried.due(id) })
		} else if ctx.Err() == nil {
			e.opt.Log.Warn("looking for signals without a verdict failed", logging.Err(err))
		}
		backlog, failed = ids[:min(len(ids), verdictBuffer)], false
	}
	rate := func(id int64) bool {
		ok := e.rate(ctx, wctx, id)
		if ok {
			delete(tried, id)
		} else {
			tried.failed(id, rateAgainAfter)
		}
		return ok
	}
	rateNew := func(id int64) {
		delete(tried, id) // of a deleted signal, whose id SQLite gave again
		rate(id)
	}
	load()
	for ctx.Err() == nil {
		select {
		case id := <-e.unrated:
			rateNew(id)
			continue
		default:
		}
		if len(backlog) > 0 {
			id := backlog[0]
			backlog = backlog[1:]
			// After a failure the model may refuse everything for a while. The next round starts behind the signal it
			// failed on, or one it can never rate would keep all others from their turn. One that failed as a new signal
			// meanwhile is not due any more.
			if tried.due(id) && !rate(id) && !failed {
				after, failed = id, true
			}
			continue
		}
		select {
		case <-ctx.Done():
		case id := <-e.unrated:
			rateNew(id)
		case <-again.C:
			load()
		}
	}
}

// tries holds what got no answer so far, by id: the signals without a verdict, or the incidents without an explanation.
// Each belongs to one loop alone.
type tries map[int64]try

type try struct {
	failures int
	again    time.Time // not before
}

func (t tries) failed(id int64, wait backoff) {
	last, ok := t[id]
	if !ok && len(t) >= maxTried {
		return // due says that it is not asked about again
	}
	if last.failures < len(wait) {
		last.again = time.Now().Add(wait[last.failures])
	}
	last.failures++
	t[id] = last
}

// due says whether an id may be asked about. With no room left to remember another one, only those known are.
func (t tries) due(id int64) bool {
	last, ok := t[id]
	if !ok {
		return len(t) < maxTried
	}
	return last.failures <= len(backoff{}) && !time.Now().Before(last.again)
}

// keep forgets all but these, the ones still without an answer.
func (t tries) keep(ids []int64) {
	open := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		open[id] = struct{}{}
	}
	maps.DeleteFunc(t, func(id int64, _ try) bool { _, ok := open[id]; return !ok })
}

// backlog returns the signals without a verdict that are open or part of an open incident: first those that still wait
// to count, then those behind after.
func (e *Engine) backlog(ctx context.Context, after int64) ([]int64, error) {
	return selectAll(ctx, e.opt.DB, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) },
		`SELECT id FROM signal s WHERE verdict IS NULL AND kind NOT IN (?, ?, ?) AND (state = ? OR state = ?
			AND EXISTS (SELECT 1 FROM incident i WHERE i.id = s.incident_id AND i.state = ?))
		ORDER BY counted_at IS NOT NULL, id <= ?, id`,
		store.SignalYoungDestination, store.SignalBypass, store.SignalVPN, store.SignalOpen, store.SignalEscalated,
		store.IncidentOpen, after)
}

// rate asks the model about one signal. It is false when that led to no verdict; the signal then counts at once.
func (e *Engine) rate(ctx, wctx context.Context, id int64) bool {
	s, in, err := e.toRate(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return true // closed, rated or gone with its device meanwhile
	}
	if err == nil {
		limit := modelTimeout
		if left := e.verdictLeft(s.first); !s.counted && left > 0 {
			limit = left
		}
		var verdict string
		if verdict, err = e.askVerdict(ctx, in, limit); err == nil {
			err = e.rated(wctx, s, verdict)
		}
	}
	if err == nil {
		return true
	}
	if ctx.Err() != nil {
		return false // says nothing about the model: the next start asks again, or counts it
	}
	// Whoever answers for the model tells the owner of it.
	e.opt.Log.Debug("a signal got no verdict", logging.Err(err))
	if err := e.count(wctx, id); err != nil {
		e.opt.Log.Warn("counting a signal without a verdict failed", logging.Err(err)) // countLoop comes back to it
	}
	return false
}

func (e *Engine) askVerdict(ctx context.Context, in VerdictInput, limit time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	verdict, err := e.opt.Verdict(ctx, in)
	if err != nil {
		return "", err
	}
	switch verdict {
	case store.VerdictLikelyHarmless, store.VerdictUnclear, store.VerdictLikelyMalicious:
		return verdict, nil
	}
	return "", fmt.Errorf("unknown verdict %q", verdict)
}

// toRate reads a signal without a verdict, also one that is part of an incident by now, and what the model is told of
// it. sql.ErrNoRows when there is none.
func (e *Engine) toRate(ctx context.Context, id int64) (signal, VerdictInput, error) {
	s, err := scanSignal(e.opt.DB.QueryRowContext(ctx, `SELECT `+signalColumns+` FROM signal
		WHERE id = ? AND verdict IS NULL AND state IN (?, ?)`, id, store.SignalOpen, store.SignalEscalated))
	if err != nil {
		return s, VerdictInput{}, err
	}
	in := VerdictInput{Kind: s.kind, Subject: s.subject}
	var d detail
	_ = json.Unmarshal([]byte(s.detail), &d) // without its examples the model only knows less
	in.Examples = slices.DeleteFunc(d.Examples, private)
	if in.Vendor, in.DeviceKind, err = e.deviceTraits(ctx, s.deviceID); err != nil {
		return s, in, err
	}
	if in.TopDomains, err = e.topDomains(ctx, s.deviceID); err != nil {
		return s, in, err
	}
	var registered sql.NullInt64
	err = e.opt.DB.QueryRowContext(ctx, `SELECT registered_at FROM domain_age WHERE domain = ?`, s.subject).Scan(&registered)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return s, in, err
	}
	if registered.Valid {
		in.Registered = time.UnixMilli(registered.Int64)
	}
	return s, in, nil
}

// deviceTraits returns what may be told of a device. sql.ErrNoRows when it is gone.
func (e *Engine) deviceTraits(ctx context.Context, id int64) (vendor, kind string, err error) {
	var mac string
	if err := e.opt.DB.QueryRowContext(ctx, `SELECT coalesce(mac, ''), kind FROM device WHERE id = ?`, id).
		Scan(&mac, &kind); err != nil {
		return "", "", err
	}
	if mac != "" && e.opt.Vendor != nil {
		if v, ok := e.opt.Vendor(mac); ok {
			vendor = v
		}
	}
	return vendor, kind, nil
}

func (e *Engine) topDomains(ctx context.Context, deviceID int64) ([]string, error) {
	// More than needed, for the private ones among them.
	domains, err := selectAll(ctx, e.opt.DB, func(rows *sql.Rows) (d string, err error) { return d, rows.Scan(&d) },
		`SELECT domain FROM device_domain WHERE device_id = ? ORDER BY queries DESC, domain LIMIT ?`, deviceID, 5*topDomains)
	if err != nil {
		return nil, fmt.Errorf("read a device's domains: %w", err)
	}
	domains = slices.DeleteFunc(domains, private)
	return domains[:min(len(domains), topDomains)], nil
}

// private says whether a domain is under no public top-level domain. Those are names of the home network whose suffix
// is not configured as local, often a device's own.
func private(domain string) bool {
	suffix, icann := publicsuffix.PublicSuffix(domain)
	return !icann && !strings.Contains(suffix, ".") // one with a dot is a listed private registry, as github.io
}

// rated stores the verdict on s. It damps only what did not count yet: what an incident or a digest told of is not
// taken back. One that still waits for its domain's date is left to dampWaiting, or to countLoop when none comes.
func (e *Engine) rated(ctx context.Context, s signal, verdict string) error {
	counts, err := e.storeVerdict(ctx, &s, verdict)
	if err != nil {
		return fmt.Errorf("store verdict: %w", err)
	}
	if counts {
		e.addUp(ctx, s)
	}
	return nil
}

// storeVerdict brings s up to date. counts: it does so from now on.
//
// A harmless verdict damps only where the domain is known to be old: the name is all the model judges by, and an
// attacker picks it. While the date can still come, the signal keeps its verdict and waits on, no longer than it would
// for the verdict itself. follow queued the domain for its age when the signal was raised.
func (e *Engine) storeVerdict(ctx context.Context, s *signal, verdict string) (counts bool, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	settings, err := e.currentLocked(ctx)
	if err != nil {
		return false, err
	}
	err = e.tx(ctx, "rate signal", func(tx *sql.Tx) error {
		// SQLite reuses the id of a deleted signal. A new one is never first seen before the one the model was asked
		// about, a merged one never after.
		now, err := scanSignal(tx.QueryRowContext(ctx, `SELECT `+signalColumns+` FROM signal WHERE id = ? AND kind = ?
			AND subject = ? AND first_seen <= ? AND verdict IS NULL AND state IN (?, ?)`,
			s.id, s.kind, s.subject, s.first, store.SignalOpen, store.SignalEscalated))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var waits bool // for the date
		if !now.counted && verdict == store.VerdictLikelyHarmless && damps(now.kind) && e.verdictLeft(now.first) > 0 {
			// The date as well: where a young domain is normal or was dismissed there is no signal of it.
			var young bool
			var registered sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM signal WHERE kind = ?1 AND subject = ?2
				AND state IN (?3, ?4)), (SELECT registered_at FROM domain_age WHERE domain = ?2)`,
				store.SignalYoungDestination, now.subject, store.SignalOpen, store.SignalEscalated).
				Scan(&young, &registered); err != nil {
				return err
			}
			if registered.Valid && Young(time.UnixMilli(registered.Int64), e.opt.Now(), For(settings.Sensitivity)) {
				young = true
			}
			now.damped = registered.Valid && !young
			waits = !registered.Valid && !young && e.opt.Registered != nil && settings.RDAP
		}
		at := e.opt.Now().UnixMilli()
		if _, err := tx.ExecContext(ctx, `UPDATE signal SET verdict = ?1, verdict_at = ?2,
			counted_at = iif(?3, NULL, coalesce(counted_at, ?2)), damped = ?4 WHERE id = ?5`,
			verdict, at, waits, now.damped, now.id); err != nil {
			return err
		}
		counts = !now.counted && !now.damped && !waits
		now.counted = !waits
		*s = now
		return nil
	})
	return counts && err == nil, err
}

// dampWaiting damps the signals rated harmless that only waited for the date of their domain, which turned out to be
// old, on every device. One whose wait is over counts, even if countLoop has yet to come to it. The caller holds e.mu.
func (e *Engine) dampWaiting(ctx context.Context, domain string) error {
	now := e.opt.Now()
	if _, err := e.opt.DB.ExecContext(ctx, `UPDATE signal SET damped = 1, counted_at = ? WHERE subject = ? AND state = ?
		AND counted_at IS NULL AND verdict = ? AND kind IN (?, ?) AND first_seen > ?`, now.UnixMilli(), domain,
		store.SignalOpen, store.VerdictLikelyHarmless, store.SignalNewDestination, store.SignalBeacon,
		now.Add(-verdictWait).UnixMilli()); err != nil {
		return fmt.Errorf("damp waiting signals: %w", err)
	}
	return nil
}

// liftDamping takes back what verdicts did for a domain that turned out to be young, on every device. Those that still
// wait for theirs count as well: nothing can damp them any more, and the incident of the young domain has to tell of
// them, or the next digest would. It returns the signals that count now.
func (e *Engine) liftDamping(ctx context.Context, domain string) ([]signal, error) {
	return selectAll(ctx, e.opt.DB, func(rows *sql.Rows) (signal, error) { return scanSignal(rows) },
		`UPDATE signal SET damped = 0, counted_at = coalesce(counted_at, ?) WHERE subject = ? AND state = ?
		AND (damped = 1 OR counted_at IS NULL) RETURNING `+signalColumns,
		e.opt.Now().UnixMilli(), domain, store.SignalOpen)
}

// describeLoop has the model write what nothing waits for: what a device is, and what an incident could mean. The queue
// only makes a new incident's explanation come at once, the database says which ones lack theirs.
func (e *Engine) describeLoop(ctx, wctx context.Context) {
	minute := time.NewTicker(kindEvery)
	defer minute.Stop()
	unexplained, tried := tries{}, map[int64]time.Time{}
	explainNew := func(id int64) {
		delete(unexplained, id) // of a deleted incident, whose id SQLite gave again
		if !e.explain(ctx, wctx, id) {
			unexplained.failed(id, explainAgainAfter)
		}
	}
	e.explainOpen(ctx, wctx, unexplained)
	e.guessKind(ctx, wctx, tried)
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-e.unexplained:
			explainNew(id)
		case <-minute.C:
			// The queue first, or a failure on one of them would be tried twice in a row.
			for range len(e.unexplained) {
				explainNew(<-e.unexplained)
			}
			e.explainOpen(ctx, wctx, unexplained)
			e.guessKind(ctx, wctx, tried)
		}
	}
}

// explainOpen has every open incident without an explanation explained that is due. One whose signals are all gone has
// nothing to explain it from.
func (e *Engine) explainOpen(ctx, wctx context.Context, tried tries) {
	if e.opt.Explain == nil || e.opt.Explained == nil {
		return
	}
	ids, err := selectAll(ctx, e.opt.DB, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) },
		`SELECT id FROM incident i WHERE state = ? AND kind = ? AND explanation IS NULL
			AND EXISTS (SELECT 1 FROM signal s WHERE s.incident_id = i.id) ORDER BY id`,
		store.IncidentOpen, store.IncidentKindBehaviour)
	if err != nil {
		if ctx.Err() == nil {
			e.opt.Log.Warn("looking for incidents without an explanation failed", logging.Err(err))
		}
		return
	}
	tried.keep(ids)
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		if tried.due(id) && !e.explain(ctx, wctx, id) {
			tried.failed(id, explainAgainAfter)
		}
	}
}

// guessKind asks what one watched device is, if there is one to ask about. tried holds when it was asked in vain.
func (e *Engine) guessKind(ctx, wctx context.Context, tried map[int64]time.Time) {
	if e.opt.DeviceKind == nil {
		return
	}
	for id, at := range tried {
		if time.Since(at) >= kindRetry {
			delete(tried, id)
		}
	}
	ids, err := selectAll(ctx, e.opt.DB, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) },
		`SELECT id FROM device WHERE learned_at IS NOT NULL AND (kind = '' OR coalesce(kind_at, 0) <= ?)
		ORDER BY kind <> '', kind_at, id`, e.opt.Now().Add(-kindStandsFor).UnixMilli())
	for _, id := range ids {
		if _, ok := tried[id]; ok {
			continue
		}
		var asked bool
		if asked, err = e.guessKindOf(ctx, wctx, id); err != nil {
			tried[id] = time.Now()
		}
		if asked || err != nil {
			break
		}
	}
	if err != nil && ctx.Err() == nil {
		e.opt.Log.Debug("a device's kind was not guessed", logging.Err(err))
	}
}

// guessKindOf is false when nothing is known to guess from.
func (e *Engine) guessKindOf(ctx, wctx context.Context, id int64) (asked bool, err error) {
	var in KindInput
	if in.Vendor, _, err = e.deviceTraits(ctx, id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if in.TopDomains, err = e.topDomains(ctx, id); err != nil {
		return false, err
	}
	if in.Vendor == "" && len(in.TopDomains) == 0 {
		return false, nil
	}
	mctx, cancel := context.WithTimeout(ctx, modelTimeout)
	defer cancel()
	kind, err := e.opt.DeviceKind(mctx, in)
	if err != nil {
		return true, err
	}
	if !slices.Contains(store.DeviceKinds, kind) {
		return true, fmt.Errorf("unknown kind of device %q", kind)
	}
	// Still watched: the id of a device deleted meanwhile may be a new one's, which has yet to learn.
	_, err = e.write(wctx, `UPDATE device SET kind = ?, kind_at = ? WHERE id = ? AND learned_at IS NOT NULL`,
		kind, e.opt.Now().UnixMilli(), id)
	return true, err
}

// queueExplanation has an incident that was just opened explained at once, or with the next look at the open ones when
// too many wait.
func (e *Engine) queueExplanation(incident int64) {
	if e.opt.Explain == nil || e.opt.Explained == nil {
		return
	}
	select {
	case e.unexplained <- incident:
	default:
	}
}

// explain has the model write what an incident could mean. It is false when that failed.
func (e *Engine) explain(ctx, wctx context.Context, incident int64) bool {
	device, in, err := e.toExplain(ctx, incident)
	if errors.Is(err, sql.ErrNoRows) {
		return true // gone with its device, or explained
	}
	if err == nil {
		err = e.writeExplanation(ctx, wctx, incident, device, in)
	}
	if err != nil && ctx.Err() == nil {
		e.opt.Log.Debug("an incident was not explained", logging.Err(err))
	}
	return err == nil
}

func (e *Engine) writeExplanation(ctx, wctx context.Context, incident, device int64, in ExplainInput) error {
	mctx, cancel := context.WithTimeout(ctx, modelTimeout)
	defer cancel()
	text, err := e.opt.Explain(mctx, in)
	if err != nil {
		return err
	}
	if text == "" {
		return errors.New("the explanation is empty")
	}
	// Deleted or merged while the model wrote: the id may be another incident's by now.
	now, _, err := e.toExplain(wctx, incident)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if now != device {
		return errors.New("the incident went to another device meanwhile")
	}
	return e.opt.Explained(wctx, incident, text)
}

// toExplain reads an incident without an explanation. sql.ErrNoRows when there is none.
func (e *Engine) toExplain(ctx context.Context, incident int64) (device int64, in ExplainInput, err error) {
	if err := e.opt.DB.QueryRowContext(ctx, `SELECT device_id FROM incident WHERE id = ? AND kind = ? AND explanation IS NULL`,
		incident, store.IncidentKindBehaviour).Scan(&device); err != nil {
		return 0, in, err
	}
	if in.Vendor, in.DeviceKind, err = e.deviceTraits(ctx, device); err != nil {
		return 0, in, err
	}
	in.Signals, err = selectAll(ctx, e.opt.DB, func(rows *sql.Rows) (s ExplainSignal, err error) {
		return s, rows.Scan(&s.Kind, &s.Subject, &s.Verdict)
	}, `SELECT kind, subject, coalesce(verdict, '') FROM signal WHERE incident_id = ? ORDER BY first_seen, id LIMIT ?`,
		incident, explainSignals)
	return device, in, err
}

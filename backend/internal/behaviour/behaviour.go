package behaviour

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/store"
)

const (
	flushEvery = 3 * time.Second
	pruneEvery = time.Hour
	// pruneChunk bounds one DELETE: it holds the write lock, and every other writer waits for it.
	pruneChunk = 1000
	warnEvery  = time.Minute
	// shutdownGrace is what the worker gets for the rest of the queue once ctx ended.
	shutdownGrace = 5 * time.Second
	defaultBuffer = 8192

	day = 24 * time.Hour
	// keepFor is how long after its last use a domain stays in the profile, a closed signal in the list and a learned
	// habit in force.
	keepFor = 90 * day
	// expireAfter closes an open signal nobody dealt with.
	expireAfter = 14 * day
	// idleAfter frees the memory of a device that went quiet.
	idleAfter = day
)

var (
	// ErrNotFound is a signal or a normal entry that does not exist, or is not in a state to be acted on.
	ErrNotFound = errors.New("not found")
	// ErrInvalid is a setting out of range.
	ErrInvalid = errors.New("invalid")
)

// Options configures an Engine.
type Options struct {
	DB  *sql.DB
	Log *slog.Logger
	// Device returns the device of an address.
	Device func(ctx context.Context, ip netip.Addr, at time.Time) (int64, error)
	// OpenIncident opens or counts up the device's behaviour incident and notifies by the incident rules; queued says
	// whether they let the message out.
	OpenIncident func(ctx context.Context, deviceID int64, title, body string, at time.Time) (id int64, queued bool, err error)
	// Digest queues one message; queued 0: no channel is switched on.
	Digest func(ctx context.Context, title, body string) (queued int, err error)
	// Registered asks the registry when a domain was registered; nil: never asked.
	Registered func(ctx context.Context, domain string) (at time.Time, known bool, err error)
	Local      []string         // the home network's own domains, never looked at
	Location   *time.Location   // of days and the digest hour, nil: time.Local
	Now        func() time.Time // nil: time.Now
	Buffer     int              // events waiting for the worker, default 8192
}

// Engine is an event.Recorder that learns what each device usually does and raises a signal for what stands out.
// Safe for concurrent use.
type Engine struct {
	opt        Options
	ch         chan event.Event
	grace      time.Duration
	candidates chan string   // domains whose age is to be found out, each once, see waiting
	rearm      chan struct{} // tells the digest loop that the hour changed
	// notifying is held, one at a time, by whoever turns signals into a message: a signal goes either into an
	// incident or into a digest. Taken only by the background loops, before mu.
	notifying chan struct{}

	warned   time.Time   // the worker's own: when it last warned
	unmarked *toldDigest // the digest loop's own: sent, but not stored yet
	lastAsk  time.Time   // the age loop's own: when it last asked a registry

	// mu guards the state below and every write of the engine once it runs. Held over the database, never over a function
	// from Options: Device may call Forget.
	mu       sync.Mutex
	devices  map[int64]*profile
	settings *Settings           // nil until read
	waiting  map[string]struct{} // what is in candidates

	dropMu      sync.Mutex // never held over anything slow, Record takes it
	dropped     recent
	lastDropped time.Time
}

var _ event.Recorder = (*Engine)(nil)

// New returns an Engine. Events wait until Run.
func New(o Options) *Engine {
	if o.Buffer <= 0 {
		o.Buffer = defaultBuffer
	}
	if o.Location == nil {
		o.Location = time.Local
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	local := make([]string, 0, len(o.Local))
	for _, d := range o.Local {
		local = append(local, strings.ToLower(strings.Trim(d, ".")))
	}
	o.Local = local
	return &Engine{
		opt: o, ch: make(chan event.Event, o.Buffer), grace: shutdownGrace,
		candidates: make(chan string, candidateBuffer), waiting: map[string]struct{}{}, rearm: make(chan struct{}, 1),
		notifying: make(chan struct{}, 1), devices: map[int64]*profile{}, dropped: recent{start: time.Now()},
	}
}

// Record queues e for the worker. It never blocks: with a full buffer the event is dropped and counted. Blocked
// queries are none of the engine's business.
func (e *Engine) Record(ev event.Event) {
	if ev.Result != event.Allowed {
		return
	}
	select {
	case e.ch <- ev:
	default:
		e.drop(1)
	}
}

// Dropped returns how many events were lost to a full buffer or a failed write within the last hour, and when the last
// one ever was.
func (e *Engine) Dropped() (lastHour uint64, last time.Time) {
	e.dropMu.Lock()
	defer e.dropMu.Unlock()
	return e.dropped.count(time.Now()), e.lastDropped
}

func (e *Engine) drop(n int) {
	if n <= 0 {
		return
	}
	e.dropMu.Lock()
	defer e.dropMu.Unlock()
	e.lastDropped = time.Now()
	e.dropped.add(e.lastDropped, uint64(n))
}

// Forget drops what is in memory of devices that were deleted or merged; the next access reads the database.
func (e *Engine) Forget(deviceIDs ...int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, id := range deviceIDs {
		delete(e.devices, id)
	}
}

// Run works the events until ctx ends, then those still queued. Call it once.
func (e *Engine) Run(ctx context.Context) {
	// Work outlives ctx by the grace period: what is in flight when it ends must not be lost.
	wctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(e.grace, cancel) })
	defer stop()

	if err := e.backfill(ctx); err != nil && ctx.Err() == nil {
		// Devices then learn from now on; the next start tries again.
		e.opt.Log.Error("reading the profiles from the query log failed", logging.Err(err))
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { e.ageLoop(ctx, wctx) })
	wg.Go(func() { e.digestLoop(ctx, wctx) })
	e.workLoop(ctx, wctx)
}

func (e *Engine) workLoop(ctx, wctx context.Context) {
	flush := time.NewTicker(flushEvery)
	defer flush.Stop()
	prune := time.NewTicker(pruneEvery)
	defer prune.Stop()

	e.prune(ctx) // not only after an hour: a process restarted more often would never get there
	for {
		select {
		case <-ctx.Done():
			// Only what is queued now: Record may go on.
			for range len(e.ch) {
				e.work(wctx, <-e.ch)
			}
			e.flush(wctx)
			return
		case ev := <-e.ch:
			e.work(wctx, ev)
		case <-flush.C:
			e.flush(wctx)
		case <-prune.C:
			e.flush(wctx)
			e.prune(ctx)
		}
	}
}

// work handles one event, or counts it as lost.
func (e *Engine) work(ctx context.Context, ev event.Event) {
	if Under(ev.Name, e.opt.Local) {
		return
	}
	domain, ok := Registrable(ev.Name)
	if !ok {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = e.opt.Now()
	}
	id, err := e.opt.Device(ctx, ev.Client, ev.Time)
	if err != nil {
		e.drop(1)
		e.warn("watching a query's device failed", err)
		return
	}
	raised, err := e.observe(ctx, id, ev, domain)
	if err != nil {
		e.drop(1)
		e.warn("watching a device's behaviour failed", err)
	}
	for _, s := range raised {
		e.follow(ctx, s)
	}
}

// prune deletes and expires what is too old, in the database and in memory.
func (e *Engine) prune(ctx context.Context) {
	now := e.opt.Now()
	for _, p := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM device_domain WHERE rowid IN (SELECT rowid FROM device_domain WHERE last_seen < ? LIMIT ?)`,
			[]any{now.Add(-keepFor).UnixMilli()}},
		{`UPDATE signal SET state = ?, closed_at = ? WHERE id IN
			(SELECT id FROM signal WHERE state = ? AND last_seen < ? LIMIT ?)`,
			[]any{store.SignalExpired, now.UnixMilli(), store.SignalOpen, now.Add(-expireAfter).UnixMilli()}},
		{`DELETE FROM signal WHERE id IN (SELECT id FROM signal WHERE state <> ? AND closed_at < ? LIMIT ?)`,
			[]any{store.SignalOpen, now.Add(-keepFor).UnixMilli()}},
		{`DELETE FROM normal WHERE id IN (SELECT id FROM normal WHERE source = ? AND last_seen < ? LIMIT ?)`,
			[]any{store.NormalLearned, now.Add(-keepFor).UnixMilli()}},
		{`DELETE FROM domain_age WHERE rowid IN (SELECT rowid FROM domain_age WHERE checked_at < ?
			AND domain NOT IN (SELECT subject FROM signal WHERE state = ?) LIMIT ?)`,
			[]any{now.Add(-ageStandsFor).UnixMilli(), store.SignalOpen}},
	} {
		if err := e.changeChunks(ctx, p.query, append(p.args, pruneChunk)...); err != nil && ctx.Err() == nil {
			e.opt.Log.Warn("deleting old behaviour data failed", logging.Err(err))
		}
	}
	e.sweep(now)
}

// changeChunks repeats query, whose last argument is pruneChunk, until it finds no full chunk any more.
func (e *Engine) changeChunks(ctx context.Context, query string, args ...any) error {
	for {
		res, err := e.write(ctx, query, args...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n < pruneChunk {
			return err
		}
	}
}

// write runs a single statement for a caller that does not hold mu: the engine's own writes never wait for each other
// in SQLite's busy handler.
func (e *Engine) write(ctx context.Context, query string, args ...any) (sql.Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.opt.DB.ExecContext(ctx, query, args...)
}

// tx runs f in a transaction, what names it in the error.
func (e *Engine) tx(ctx context.Context, what string, f func(*sql.Tx) error) error {
	tx, err := e.opt.DB.BeginTx(ctx, nil)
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

// warn logs a failure of the worker at most once per warnEvery: a broken disk fails with every event.
func (e *Engine) warn(msg string, err error) {
	if now := time.Now(); e.warned.IsZero() || now.Sub(e.warned) >= warnEvery {
		e.warned = now
		e.opt.Log.Warn(msg, logging.Err(err))
	}
}

// date returns the local day of t as yyyymmdd, back days earlier.
func (e *Engine) date(t time.Time, back int) int {
	y, m, d := t.In(e.opt.Location).Date()
	// Noon exists on every day, midnight does not.
	y, m, d = time.Date(y, m, d-back, 12, 0, 0, 0, e.opt.Location).Date()
	return y*10000 + int(m)*100 + d
}

// recent counts what happened within the last hour, minute by minute: the oldest minute goes as a whole.
type recent struct {
	start  time.Time // minutes count from here: the monotonic clock ignores a change of the wall clock
	counts [60]struct {
		minute int64 // the one counted, a place is used again an hour later
		n      uint64
	}
}

func (r *recent) minute(now time.Time) int64 { return int64(max(now.Sub(r.start), 0) / time.Minute) }

func (r *recent) add(now time.Time, n uint64) {
	at := r.minute(now)
	c := &r.counts[at%int64(len(r.counts))]
	if c.minute != at {
		c.minute, c.n = at, 0
	}
	c.n += n
}

func (r *recent) count(now time.Time) uint64 {
	oldest := r.minute(now) - int64(len(r.counts)) + 1
	var sum uint64
	for _, c := range r.counts {
		if c.minute >= oldest {
			sum += c.n
		}
	}
	return sum
}

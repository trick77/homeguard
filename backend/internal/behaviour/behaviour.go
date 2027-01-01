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
	"sync/atomic"
	"time"

	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/homeguard/internal/vpnapi"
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
	// keepFor is how long after its last use a domain stays in the profile and a learned habit in force, and how long
	// a closed signal stays in the list unless SetKeepSignals says otherwise.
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
	// OpenIncident opens or counts up the device's behaviour incident and notifies by the incident rules, only
	// that a behaviour incident is never held for the device's window; queued says whether they let the message out. It
	// works in the engine's transaction only, and must not call back.
	OpenIncident func(ctx context.Context, tx *sql.Tx, deviceID int64, title, body string, at time.Time) (id int64, queued bool, err error)
	// Digest queues one message, in the engine's transaction as well; queued 0: no channel is switched on.
	Digest func(ctx context.Context, tx *sql.Tx, title, body string) (queued int, err error)
	// Wake is called once a transaction with a message in it is committed; nil: nobody waits for that.
	Wake func()
	// Registered asks the registry when a domain was registered; nil: never asked.
	Registered func(ctx context.Context, domain string) (at time.Time, known bool, err error)
	// AllowFrozen lets a frozen device ask for a domain from now on; nil: no device is ever frozen.
	AllowFrozen func(ctx context.Context, deviceID int64, domain string) error

	// The model. Nil, each on its own: there is none, and everything works without it. Any error means no answer now.

	// Verdict returns one of store's verdicts on a signal.
	Verdict func(ctx context.Context, in VerdictInput) (string, error)
	// DeviceKind returns one of store.DeviceKinds.
	DeviceKind func(ctx context.Context, in KindInput) (string, error)
	// Explain writes what an incident could mean, Explained stores that.
	Explain   func(ctx context.Context, in ExplainInput) (string, error)
	Explained func(ctx context.Context, incidentID int64, text string) error
	// Summarise writes a paragraph to the figures of a week.
	Summarise func(ctx context.Context, facts SummaryFacts) (string, error)
	// Vendor returns who made the device with a MAC address; nil: never known.
	Vendor func(mac string) (string, bool)

	Local    []string         // the home network's own domains, never looked at
	Location *time.Location   // of days and the digest hour, nil: time.Local
	Now      func() time.Time // nil: time.Now
	Buffer   int              // events waiting for the worker, default 8192
}

// Engine is an event.Recorder that learns what each device usually does and raises a signal for what stands out.
// Safe for concurrent use.
type Engine struct {
	opt          Options
	ch           chan event.Event
	grace        time.Duration
	candidates   chan string   // domains whose age is to be found out, each once, see waiting
	unrated      chan int64    // new signals the model is to rate
	unexplained  chan int64    // incidents it is to explain
	recount      chan struct{} // tells the count loop that another signal waits
	rearm        chan struct{} // tells the digest loop that the hour changed
	rearmSummary chan struct{} // the summary loop likewise
	keepSignals  atomic.Int64  // a time.Duration, see SetKeepSignals

	warned  time.Time // the worker's own: when it last warned
	lastAsk time.Time // the age loop's own: when it last asked a registry

	// mu guards the state below and every write of the engine once it runs, so a signal goes either into an incident or
	// into a digest. Held over the database, never over a function from Options: Device may call Forget, the model takes
	// minutes. OpenIncident and Digest are the exception, they run inside the engine's transaction.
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
	e := &Engine{
		opt: o, ch: make(chan event.Event, o.Buffer), grace: shutdownGrace,
		candidates: make(chan string, candidateBuffer), waiting: map[string]struct{}{},
		unrated: make(chan int64, verdictBuffer), unexplained: make(chan int64, explainBuffer),
		recount: make(chan struct{}, 1), rearm: make(chan struct{}, 1), rearmSummary: make(chan struct{}, 1),
		devices: map[int64]*profile{}, dropped: recent{start: time.Now()},
	}
	e.keepSignals.Store(int64(keepFor))
	return e
}

// SetKeepSignals sets how long a closed signal stays, from the next hourly prune on. d <= 0 changes nothing.
func (e *Engine) SetKeepSignals(d time.Duration) {
	if d > 0 {
		e.keepSignals.Store(int64(d))
	}
}

// nudge tells a loop to look again, unless it was told already.
func nudge(loop chan<- struct{}) {
	select {
	case loop <- struct{}{}:
	default:
	}
}

func (e *Engine) wake() {
	if e.opt.Wake != nil {
		e.opt.Wake()
	}
}

// Record queues e for the worker. It never blocks: with a full buffer the event is dropped and counted. Blocked
// queries are none of the engine's business, but for those a frozen device was refused, and those for another resolver or
// of a VPN's app. A banned device raises nothing: the owner has already decided about it.
func (e *Engine) Record(ev event.Event) {
	if ev.Banned {
		return
	}
	if !ev.Frozen && !ev.OwnDNS && !teaches(ev) {
		if _, vpn := vpnapi.Find(ev.Name); !vpn {
			return
		}
	}
	select {
	case e.ch <- ev:
	default:
		e.drop(1)
	}
}

// teaches says whether an event tells what the device usually does. Passed: a name a list would have blocked must neither
// become normal for the device nor count as a new destination. Rewritten: the owner's own answer. SafeSearch: homeguard's.
func teaches(ev event.Event) bool {
	return ev.Result == event.Allowed && ev.Passed == "" && !ev.Rewritten && !ev.SafeSearch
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

// Forget drops what is in memory of devices whose rows are gone or changed behind the engine's back; the next access
// reads the database. What waits for the model needs no care: the queues hold ids alone, and an id whose row is gone or
// of no use any more is skipped when its turn comes. A merged signal keeps its place, its time to count is read from the
// database.
func (e *Engine) Forget(deviceIDs ...int64) {
	defer nudge(e.recount)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, id := range deviceIDs {
		delete(e.devices, id)
	}
}

// Merged is Forget for two devices that were merged in the database, from into to. What was not written of either yet
// is written to device to first, it exists nowhere else; after a failure it counts as lost. Written after the merge and
// not before: nothing can come in between. The caller must not hold a transaction.
func (e *Engine) Merged(from, to int64) {
	defer nudge(e.recount)
	e.mu.Lock()
	defer e.mu.Unlock()
	var (
		dirty  []*profile
		events int
	)
	for _, id := range []int64{from, to} {
		if p := e.devices[id]; p != nil && p.dirty() {
			p.id = to
			dirty = append(dirty, p)
			events += p.pending
		}
		delete(e.devices, id)
	}
	if len(dirty) == 0 {
		return
	}
	// No caller's context: the merge is done, what it leaves behind must follow.
	ctx := context.Background()
	if err := e.tx(ctx, "write merged profiles", func(tx *sql.Tx) error {
		for _, p := range dirty {
			if _, err := p.write(ctx, tx); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		e.drop(events)
		e.opt.Log.Warn("writing the profiles of merged devices failed", logging.Err(err)) // warn is the worker's own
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
	wg.Go(func() { e.summaryLoop(ctx, wctx) })
	wg.Go(func() { e.countLoop(ctx, wctx) })
	wg.Go(func() { e.verdictLoop(ctx, wctx) })
	wg.Go(func() { e.describeLoop(ctx, wctx) })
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
		{`DELETE FROM device_peak WHERE (device_id, hour) IN (SELECT device_id, hour FROM device_peak WHERE hour < ? LIMIT ?)`,
			[]any{hourOf(now.Add(-keepFor))}},
		{`UPDATE signal SET state = ?, closed_at = ? WHERE id IN
			(SELECT id FROM signal WHERE state = ? AND last_seen < ? LIMIT ?)`,
			[]any{store.SignalExpired, now.UnixMilli(), store.SignalOpen, now.Add(-expireAfter).UnixMilli()}},
		// An open incident keeps its signals, however old: they are all it tells.
		{`DELETE FROM signal WHERE id IN (SELECT s.id FROM signal s WHERE s.state <> ? AND s.closed_at < ?
			AND NOT EXISTS (SELECT 1 FROM incident i WHERE i.id = s.incident_id AND i.state = ?) LIMIT ?)`,
			[]any{
				store.SignalOpen, now.Add(-time.Duration(e.keepSignals.Load())).UnixMilli(), store.IncidentOpen,
			}},
		{`DELETE FROM normal WHERE id IN (SELECT id FROM normal WHERE source = ? AND last_seen < ? LIMIT ?)`,
			[]any{store.NormalLearned, now.Add(-keepFor).UnixMilli()}},
		{`DELETE FROM domain_age WHERE rowid IN (SELECT rowid FROM domain_age WHERE checked_at < ?
			AND domain NOT IN (SELECT subject FROM signal WHERE state = ?) LIMIT ?)`,
			[]any{now.Add(-ageStandsFor).UnixMilli(), store.SignalOpen}},
		{`DELETE FROM summary WHERE week IN (SELECT week FROM summary WHERE created_at < ? LIMIT ?)`,
			[]any{now.Add(-keepFor).UnixMilli()}},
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

// selectAll returns every row of a query as scan reads it.
func selectAll[T any](ctx context.Context, db interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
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

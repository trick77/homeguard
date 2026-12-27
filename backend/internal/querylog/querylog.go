// Package querylog writes every reported query to the database. DNS never waits for it: events queue in memory for a
// single writer, and what does not fit is dropped and counted.
package querylog

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/store"
)

const (
	flushEvery = time.Second
	batchSize  = 500
	pruneEvery = time.Hour
	// pruneChunk bounds one DELETE: it holds the write lock, and every other writer waits for it.
	pruneChunk = 1000
	warnEvery  = time.Minute
	// shutdownGrace is what the writer gets to write its rest once ctx ended.
	shutdownGrace = 5 * time.Second

	defaultBuffer    = 8192
	defaultKeep      = 30 * 24 * time.Hour
	defaultKeepHours = 90 * 24 * time.Hour
)

// Options configures a Log.
type Options struct {
	DB        *sql.DB
	Device    func(ctx context.Context, ip netip.Addr, at time.Time) (int64, error)
	Log       *slog.Logger
	Buffer    int           // events waiting for the writer, default 8192
	Keep      time.Duration // of query rows, default 30 days; SetKeep changes it
	KeepHours time.Duration // of query_hour rows, default 90 days; SetKeep changes it
}

// Log is the query log, an event.Recorder.
type Log struct {
	opt   Options
	ch    chan event.Event
	wake  chan struct{} // tells Run to prune now
	grace time.Duration
	chunk int // rows, see pruneChunk

	// The writer's own: when it last warned.
	writeWarned, deviceWarned time.Time

	mu              sync.Mutex // never held over anything slow, Record takes it
	dropped         recent
	lastDropped     time.Time
	keep, keepHours time.Duration // the retention in force, opt has only the first one
}

// New returns a Log. Events wait until Run.
func New(o Options) *Log {
	if o.Buffer <= 0 {
		o.Buffer = defaultBuffer
	}
	if o.Keep <= 0 {
		o.Keep = defaultKeep
	}
	if o.KeepHours <= 0 {
		o.KeepHours = defaultKeepHours
	}
	return &Log{
		opt: o, ch: make(chan event.Event, o.Buffer), wake: make(chan struct{}, 1), grace: shutdownGrace,
		chunk: pruneChunk, dropped: newRecent(time.Hour, time.Now()), keep: o.Keep, keepHours: o.KeepHours,
	}
}

// SetKeep changes how long query rows and query_hour rows are kept; a value <= 0 leaves that period as it is. A running
// Log deletes what is now too old at once.
func (l *Log) SetKeep(keep, keepHours time.Duration) {
	l.mu.Lock()
	if keep > 0 {
		l.keep = keep
	}
	if keepHours > 0 {
		l.keepHours = keepHours
	}
	l.mu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default: // one is pending, it will read the new values
	}
}

// Record queues e for the writer. It never blocks: with a full buffer the event is dropped and counted.
func (l *Log) Record(e event.Event) {
	select {
	case l.ch <- e:
	default:
		l.drop(1)
	}
}

// Dropped returns how many events were lost to a full buffer or a failed write within the last hour, and when the last
// one ever was.
func (l *Log) Dropped() (lastHour uint64, last time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dropped.count(time.Now()), l.lastDropped
}

func (l *Log) drop(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastDropped = time.Now()
	l.dropped.add(l.lastDropped, uint64(max(n, 0)))
}

// Run writes events and deletes old rows until ctx ends, then writes what is still queued. Call it once.
func (l *Log) Run(ctx context.Context) {
	// Writes outlive ctx by the grace period: the batch in flight when it ends must not be lost.
	wctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(l.grace, cancel) })
	defer stop()

	flush := time.NewTicker(flushEvery)
	defer flush.Stop()
	prune := time.NewTicker(pruneEvery)
	defer prune.Stop()

	table := 0 // to prune next. At the start, not only after an hour: a process restarted more often would never get there
	always := make(chan struct{})
	close(always)
	batch := make([]event.Event, 0, batchSize)
	add := func(e event.Event) {
		if batch = append(batch, e); len(batch) >= batchSize {
			l.flush(wctx, batch)
			batch = batch[:0]
		}
	}
	// Only what is queued now: Record may go on.
	addQueued := func() {
		for range len(l.ch) {
			add(<-l.ch)
		}
	}
	for {
		var pruning <-chan struct{} // ready while there is something to prune, else never
		if table < len(pruned) {
			pruning = always
		}
		select {
		case <-ctx.Done():
			addQueued()
			l.flush(wctx, batch)
			return
		case e := <-l.ch:
			add(e)
		case <-flush.C:
			l.flush(wctx, batch)
			batch = batch[:0]
		case <-prune.C:
			table = 0
		case <-l.wake:
			table = 0
		case <-pruning:
			// The queue first: a long backlog of old rows must not let it fill up.
			addQueued()
			table = l.pruneNext(ctx, table, time.Now())
		}
	}
}

// flush writes the batch, or drops and counts it.
func (l *Log) flush(ctx context.Context, batch []event.Event) {
	if len(batch) == 0 {
		return
	}
	if err := l.write(ctx, batch, l.devices(ctx, batch)); err != nil {
		l.drop(len(batch))
		l.warn(&l.writeWarned, "writing the query log failed", "events", len(batch), "err", err)
	}
}

// devices resolves each client of the batch once; one that fails is missing. It runs before the transaction: Device
// writes too and would wait for the batch's lock.
func (l *Log) devices(ctx context.Context, batch []event.Event) map[netip.Addr]int64 {
	last := make(map[netip.Addr]time.Time)
	for _, e := range batch {
		if at, ok := last[e.Client]; !ok || e.Time.After(at) {
			last[e.Client] = e.Time
		}
	}
	ids := make(map[netip.Addr]int64, len(last))
	for ip, at := range last {
		id, err := l.opt.Device(ctx, ip, at)
		if err != nil {
			l.warn(&l.deviceWarned, "logging queries without their device", "err", err)
			continue
		}
		ids[ip] = id
	}
	return ids
}

func (l *Log) write(ctx context.Context, batch []event.Event, devices map[netip.Addr]int64) error {
	type hourKey struct {
		hour   int64
		result event.Result
		cached bool
	}
	type counts struct{ queries, blocked int }
	hours := make(map[hourKey]int)
	perDevice := make(map[int64]counts)

	tx, err := l.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// The device is looked up again: one deleted since it was resolved would fail the whole batch on its foreign key.
	ins, err := tx.PrepareContext(ctx, `INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode,
		list_id, rule, answer_ip, duration_ms, note)
		VALUES (?, (SELECT id FROM device WHERE id = ?), ?, ?, ?, ?, ?, ?, nullif(?, 0), ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	for _, e := range batch {
		ts := e.Time.UnixMilli()
		id, known := devices[e.Client]
		answer := ""
		if e.Answer.IsValid() {
			answer = e.Answer.String()
		}
		if _, err := ins.ExecContext(ctx, ts, sql.NullInt64{Int64: id, Valid: known}, e.Client.String(), e.Name,
			int64(e.Qtype), string(e.Result), e.Cached, e.Rcode, e.ListID, e.Rule, answer,
			e.Duration.Milliseconds(), note(e)); err != nil {
			return fmt.Errorf("insert query: %w", err)
		}
		hours[hourKey{ts - ts%time.Hour.Milliseconds(), e.Result, e.Cached}]++
		if known {
			c := perDevice[id]
			c.queries++
			if e.Result != event.Allowed {
				c.blocked++
			}
			perDevice[id] = c
		}
	}
	for k, n := range hours {
		if _, err := tx.ExecContext(ctx, `INSERT INTO query_hour (hour, result, cached, count) VALUES (?, ?, ?, ?)
			ON CONFLICT (hour, result, cached) DO UPDATE SET count = count + excluded.count`,
			k.hour, string(k.result), k.cached, n); err != nil {
			return fmt.Errorf("count hour: %w", err)
		}
	}
	for id, c := range perDevice {
		if _, err := tx.ExecContext(ctx, `UPDATE device SET queries = queries + ?, blocked = blocked + ? WHERE id = ?`,
			c.queries, c.blocked, id); err != nil {
			return fmt.Errorf("count device: %w", err)
		}
	}
	return tx.Commit()
}

// note is why e was let through or answered locally. The pause goes first: it hid a block.
func note(e event.Event) string {
	switch {
	case e.Passed != "":
		return store.NotePaused
	case e.Rewritten:
		return store.NoteRewritten
	}
	return ""
}

// pruned is the tables with a retention. query deletes at most a number of rows from before a time.
var pruned = [...]struct {
	query string
	keep  func(*Log) time.Duration // the caller holds mu
}{
	{
		`DELETE FROM query WHERE id IN (SELECT id FROM query WHERE ts < ? ORDER BY ts LIMIT ?)`,
		func(l *Log) time.Duration { return l.keep },
	},
	{
		`DELETE FROM query_hour WHERE (hour, result, cached) IN
			(SELECT hour, result, cached FROM query_hour WHERE hour < ? LIMIT ?)`,
		func(l *Log) time.Duration { return l.keepHours },
	},
}

// pruneNext deletes one chunk of what is older than the retention from a table of pruned and returns the table to go on
// with: the same after a full chunk, the next one after a smaller one or a failure.
func (l *Log) pruneNext(ctx context.Context, table int, now time.Time) int {
	p := pruned[table]
	l.mu.Lock()
	keep := p.keep(l) // read for every chunk: a longer retention saves what is not deleted yet
	l.mu.Unlock()
	n, err := l.deleteChunk(ctx, p.query, now.Add(-keep))
	if err != nil && ctx.Err() == nil {
		l.opt.Log.Warn("deleting old queries failed", "err", err)
	}
	if err != nil || n < int64(l.chunk) {
		return table + 1
	}
	return table
}

func (l *Log) deleteChunk(ctx context.Context, query string, before time.Time) (int64, error) {
	res, err := l.opt.DB.ExecContext(ctx, query, before.UnixMilli(), l.chunk)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// warn logs at most once per warnEvery: a broken disk fails every second.
func (l *Log) warn(last *time.Time, msg string, args ...any) {
	if now := time.Now(); last.IsZero() || now.Sub(*last) >= warnEvery {
		*last = now
		l.opt.Log.Warn(msg, args...)
	}
}

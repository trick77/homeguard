// Package querylog writes every reported query to the database. DNS never waits for it: events queue in memory for a
// single writer, and what does not fit is dropped and counted.
package querylog

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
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
	// maxKeepNames is the longest the counters per name and those of the top lists are kept: they are by far the most
	// rows, and nothing shows more than 30 days of them.
	maxKeepNames = 30 * 24 * time.Hour
	// keepSlots is how long the counters per 10 minutes are kept: only what shows 24 hours reads them.
	keepSlots = 48 * time.Hour
)

// Options configures a Log.
type Options struct {
	DB        *sql.DB
	Device    func(ctx context.Context, ip netip.Addr, at time.Time) (int64, error)
	Log       *slog.Logger
	Buffer    int           // events waiting for the writer, default 8192
	Keep      time.Duration // of query rows, default 30 days; SetKeep changes it
	KeepHours time.Duration // of query_hour and stat_hour rows, default 90 days; SetKeep changes it
}

// Log is the query log, an event.Recorder.
type Log struct {
	opt   Options
	ch    chan event.Event
	wake  chan struct{} // tells Run to prune now
	sync  chan chan struct{}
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
		opt: o, ch: make(chan event.Event, o.Buffer), wake: make(chan struct{}, 1),
		sync: make(chan chan struct{}), grace: shutdownGrace, chunk: pruneChunk, dropped: newRecent(time.Hour, time.Now()), keep: o.Keep, keepHours: o.KeepHours,
	}
}

// SetKeep changes how long query rows and the hourly counters are kept; a value <= 0 leaves that period as it is. A
// running Log deletes what is now too old at once.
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

// Sync waits until what was recorded before is written, or dropped, and until ctx ends at most.
func (l *Log) Sync(ctx context.Context) error {
	done := make(chan struct{})
	select {
	case l.sync <- done:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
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
		case done := <-l.sync:
			addQueued()
			l.flush(wctx, batch)
			batch = batch[:0]
			close(done)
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
	type deviceHour struct{ hour, device int64 }
	deviceHours := make(map[deviceHour]counts)
	type blockedHour struct {
		hour   int64
		name   string
		result event.Result
	}
	blockedHours := make(map[blockedHour]int)
	stats := make(map[statKey]int)
	slots := make(map[slotKey]int)

	tx, err := l.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// The device is looked up again: one deleted since it was resolved would fail the whole batch on its foreign key.
	ins, err := tx.PrepareContext(ctx, `INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode,
		list_id, rule, answer_ip, duration_ms, note, route_id)
		VALUES (?, (SELECT id FROM device WHERE id = ?), ?, ?, ?, ?, ?, ?, nullif(?, 0), ?, ?, ?, ?, nullif(?, 0))`)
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
			e.Duration.Milliseconds(), note(e), e.Route); err != nil {
			return fmt.Errorf("insert query: %w", err)
		}
		hour := ts - ts%time.Hour.Milliseconds()
		hours[hourKey{hour, e.Result, e.Cached}]++
		countStats(stats, hour, e)
		countSlot(slots, ts-ts%store.Slot.Milliseconds(), e)
		blocked := 0
		if e.Result != event.Allowed {
			blocked = 1
			blockedHours[blockedHour{hour, e.Name, e.Result}]++
		}
		if known {
			k := deviceHour{hour, id}
			c, h := perDevice[id], deviceHours[k]
			perDevice[id] = counts{c.queries + 1, c.blocked + blocked}
			deviceHours[k] = counts{h.queries + 1, h.blocked + blocked}
		}
	}
	for k, n := range hours {
		if _, err := tx.ExecContext(ctx, `INSERT INTO query_hour (hour, result, cached, count) VALUES (?, ?, ?, ?)
			ON CONFLICT (hour, result, cached) DO UPDATE SET count = count + excluded.count`,
			k.hour, string(k.result), k.cached, n); err != nil {
			return fmt.Errorf("count hour: %w", err)
		}
	}
	if err := writeStats(ctx, tx, stats); err != nil {
		return fmt.Errorf("count statistics: %w", err)
	}
	for k, n := range slots {
		if _, err := tx.ExecContext(ctx, `INSERT INTO stat_slot (slot, kind, key, count) VALUES (?, ?, ?, ?)
			ON CONFLICT (slot, kind, key) DO UPDATE SET count = count + excluded.count`,
			k.slot, k.kind, k.key, n); err != nil {
			return fmt.Errorf("count slot: %w", err)
		}
	}
	for id, c := range perDevice {
		if _, err := tx.ExecContext(ctx, `UPDATE device SET queries = queries + ?, blocked = blocked + ? WHERE id = ?`,
			c.queries, c.blocked, id); err != nil {
			return fmt.Errorf("count device: %w", err)
		}
	}
	for k, c := range deviceHours {
		// Out of device: one deleted since it was resolved counts nowhere, instead of failing the batch.
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_hour (hour, device_id, queries, blocked)
			SELECT ?, id, ?, ? FROM device WHERE id = ?
			ON CONFLICT (hour, device_id) DO UPDATE SET queries = queries + excluded.queries,
				blocked = blocked + excluded.blocked`, k.hour, c.queries, c.blocked, k.device); err != nil {
			return fmt.Errorf("count device's hour: %w", err)
		}
	}
	for k, n := range blockedHours {
		if _, err := tx.ExecContext(ctx, `INSERT INTO blocked_hour (hour, name, result, count) VALUES (?, ?, ?, ?)
			ON CONFLICT (hour, name, result) DO UPDATE SET count = count + excluded.count`,
			k.hour, k.name, string(k.result), n); err != nil {
			return fmt.Errorf("count blocked name: %w", err)
		}
	}
	return tx.Commit()
}

// statKey is the primary key of stat_hour.
type statKey struct {
	hour      int64
	kind, key string
}

// countStats adds e to the counters of its hour.
func countStats(stats map[statKey]int, hour int64, e event.Event) {
	add := func(kind, key string) { stats[statKey{hour, kind, key}]++ }
	add(store.StatQtype, strconv.Itoa(int(e.Qtype)))
	add(store.StatRcode, strconv.Itoa(e.Rcode))
	if e.Name != "" {
		add(store.StatName, e.Name)
	}
	if kind, class := timeOf(e); kind != "" {
		add(kind, class)
	}
	switch e.Result {
	case event.Blocked:
		add(store.StatBlocked, strconv.FormatInt(blocker(e), 10))
	case event.ThreatBlocked: // always a list or the owner's own
		add(store.StatBlockedThreats, strconv.FormatInt(e.ListID, 10))
	case event.Allowed:
	}
}

// timeOf returns the kind e's time counts for and its time class, "" for neither the cache nor an upstream.
func timeOf(e event.Event) (kind, class string) {
	switch {
	case e.Rewritten: // answered here, its time says nothing about the cache or an upstream
		return "", ""
	case e.Cached:
		kind = store.StatTimeCache
	case e.Upstream:
		kind = store.StatTimeUpstream
	default:
		return "", ""
	}
	class = strconv.FormatInt(store.TimeClass(e.Duration.Milliseconds()), 10)
	if kind == store.StatTimeUpstream {
		class = store.RoutedKey(e.Route, class)
	}
	return kind, class
}

// slotKey is the primary key of stat_slot.
type slotKey struct {
	slot      int64
	kind, key string
}

// countSlot adds e to the counters of its 10 minutes.
func countSlot(slots map[slotKey]int, slot int64, e event.Event) {
	add := func(kind, key string) { slots[slotKey{slot, kind, key}]++ }
	switch e.Result {
	case event.Allowed:
		add(store.SlotAllowed, "")
		if e.Cached {
			add(store.SlotAllowedCached, "")
		}
	case event.Blocked:
		add(store.SlotBlocked, "")
	case event.ThreatBlocked:
		add(store.SlotThreatBlocked, "")
	}
	if kind, class := timeOf(e); kind != "" {
		add(kind, class)
	}
}

// blocker is the id a Blocked e counts for: what refused it if that was no list, else the list's. The order is that of
// note.
func blocker(e event.Event) int64 {
	switch {
	case e.Banned:
		return store.StatBannedID
	case e.Frozen:
		return store.StatFrozenID
	case e.OwnDNS:
		return store.StatOwnDNSID
	case e.Service:
		return store.StatServiceID
	case e.Rebind:
		return store.StatRebindID
	case e.SafeSearch:
		return store.StatSafeSearchID
	}
	return e.ListID
}

func writeStats(ctx context.Context, tx *sql.Tx, stats map[statKey]int) error {
	ups, err := tx.PrepareContext(ctx, `INSERT INTO stat_hour (hour, kind, key, count) VALUES (?, ?, ?, ?)
		ON CONFLICT (kind, hour, key) DO UPDATE SET count = count + excluded.count`)
	if err != nil {
		return err
	}
	defer func() { _ = ups.Close() }()
	for k, n := range stats {
		if _, err := ups.ExecContext(ctx, k.hour, k.kind, k.key, n); err != nil {
			return err
		}
	}
	return nil
}

// note is why e was let through, answered locally, refused without a list or changed by Safe Search. The pause goes
// first: it hid a block. Then the owner's own answer, before all others. A resolver's name that was only seen has none.
func note(e event.Event) string {
	switch {
	case e.Passed != "":
		return store.NotePaused
	case e.Rewritten:
		return store.NoteRewritten
	case e.Banned:
		return store.NoteBanned
	case e.Frozen:
		return store.NoteFrozen
	case e.OwnDNS && e.Result == event.Blocked:
		return store.NoteBypass
	case e.Service:
		return store.NoteService
	case e.Rebind:
		return store.NoteRebind
	case e.SafeSearch:
		return store.NoteSafeSearch
	}
	return ""
}

// prunable is rows with a retention. query deletes at most a number of them from before a time, its parameters are
// args, the time and the number.
type prunable struct {
	query string
	args  []any
	keep  func(*Log) time.Duration // the caller holds mu
}

// pruned is a table each, and stat_hour one kind after the other: its key begins with the kind.
var pruned = func() []prunable {
	keepHours := func(l *Log) time.Duration { return l.keepHours }
	keepNames := func(l *Log) time.Duration { return min(l.keepHours, maxKeepNames) }
	all := []prunable{
		{
			query: `DELETE FROM query WHERE id IN (SELECT id FROM query WHERE ts < ? ORDER BY ts LIMIT ?)`,
			keep:  func(l *Log) time.Duration { return l.keep },
		},
		{
			query: `DELETE FROM query_hour WHERE (hour, result, cached) IN
				(SELECT hour, result, cached FROM query_hour WHERE hour < ? LIMIT ?)`,
			keep: keepHours,
		},
		{
			// Up to the last row of the chunk, as for stat_hour below.
			query: `DELETE FROM stat_slot WHERE (slot, kind, key) <= (SELECT slot, kind, key FROM
				(SELECT slot, kind, key FROM stat_slot WHERE slot < ? ORDER BY slot, kind, key LIMIT ?)
				ORDER BY slot DESC, kind DESC, key DESC LIMIT 1)`,
			keep: func(*Log) time.Duration { return keepSlots },
		},
		{
			query: `DELETE FROM device_hour WHERE (hour, device_id) <= (SELECT hour, device_id FROM
				(SELECT hour, device_id FROM device_hour WHERE hour < ? ORDER BY hour, device_id LIMIT ?)
				ORDER BY hour DESC, device_id DESC LIMIT 1)`,
			keep: keepNames,
		},
		{
			query: `DELETE FROM blocked_hour WHERE (hour, name, result) <= (SELECT hour, name, result FROM
				(SELECT hour, name, result FROM blocked_hour WHERE hour < ? ORDER BY hour, name, result LIMIT ?)
				ORDER BY hour DESC, name DESC, result DESC LIMIT 1)`,
			keep: keepNames,
		},
	}
	for _, kind := range store.StatKinds {
		p := prunable{
			// Up to the last row of the chunk, not IN its rows: for that SQLite walks the whole table.
			query: `DELETE FROM stat_hour WHERE kind = ?1 AND (hour, key) <= (SELECT hour, key FROM
				(SELECT hour, key FROM stat_hour WHERE kind = ?1 AND hour < ?2 ORDER BY hour, key LIMIT ?3)
				ORDER BY hour DESC, key DESC LIMIT 1)`,
			args: []any{kind},
			keep: keepHours,
		}
		if kind == store.StatName {
			p.keep = keepNames
		}
		all = append(all, p)
	}
	return all
}()

// pruneNext deletes one chunk of what is older than the retention from an entry of pruned and returns the one to go on
// with: the same after a full chunk, the next one after a smaller one or a failure.
func (l *Log) pruneNext(ctx context.Context, table int, now time.Time) int {
	p := pruned[table]
	l.mu.Lock()
	keep := p.keep(l) // read for every chunk: a longer retention saves what is not deleted yet
	l.mu.Unlock()
	n, err := l.deleteChunk(ctx, p, now.Add(-keep))
	if err != nil && ctx.Err() == nil {
		l.opt.Log.Warn("deleting old queries failed", "err", err)
	}
	if err != nil || n < int64(l.chunk) {
		return table + 1
	}
	return table
}

func (l *Log) deleteChunk(ctx context.Context, p prunable, before time.Time) (int64, error) {
	res, err := l.opt.DB.ExecContext(ctx, p.query, append(slices.Clone(p.args), before.UnixMilli(), l.chunk)...)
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

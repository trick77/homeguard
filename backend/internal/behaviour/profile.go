package behaviour

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/owndns"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/homeguard/internal/vpnapi"
)

const (
	// learnDays is how many days a device has to be active before it is watched.
	learnDays = 7
	// quietDays is how many days before today must have been quiet.
	quietDays = 7
	// beaconAge is how long after its first query a domain is new enough for a beacon.
	beaconAge = 7 * day

	maxBeacons     = 64  // domains followed per device
	maxBeaconTimes = 256 // queries kept per domain, over two hours of the fastest beacon
	maxLookups     = 32  // lookup windows per device
	examples       = 3   // names kept with an nx_burst or a domain_burst

	// repeatAfter is how long the same refusal or the same resolver's name on a device is not looked at again.
	repeatAfter = time.Hour

	// recentHours is how many of a device's latest active hours tell what is usual for it: two weeks of one that is always
	// on. One that runs an hour a day needs longer to get there, so they are kept for keepFor.
	recentHours = 14 * 24

	backfillRead  = 5000 // query rows per read
	backfillWrite = 500  // profile rows per transaction
)

// profile is what is known of one device. Guarded by Engine.mu.
type profile struct {
	id         int64
	learned    time.Time // zero while learning
	activeDays int
	lastDay    int // yyyymmdd

	domains map[string]*known
	newDays map[int]int // new domains per local day, only recent days matter
	normal  map[normalKey]struct{}

	// Lost with the process: they fill up again within their hours.
	beacons map[string][]time.Time
	nx      *Window
	lookups map[string]*Window
	repeats map[normalKey]time.Time // the last query observation.hitHourly let through
	recent  *Window                 // every domain
	burst   ongoing

	peaks map[int64]int // the most in recent during an hour, by its start in unix ms; of a burst only its limit
	usual struct {      // from peaks, as of an hour
		hour    int64
		domains int
	}

	lastEvent time.Time
	// Not written yet.
	dirtyDevice  bool
	dirtyDomains map[string]struct{}
	dirtyPeaks   map[int64]struct{}
	pending      int // events
}

// ongoing is the last domain_burst raised. It is raised as soon as it is one; what it grows to is added later.
type ongoing struct {
	signal int64 // its id, 0 for none
	detail detail
	last   int64 // unix ms
	grown  bool  // not written yet
	closed bool  // by the owner, and not over yet
}

func newProfile(id int64) *profile {
	return &profile{
		id: id, domains: map[string]*known{}, newDays: map[int]int{}, normal: map[normalKey]struct{}{},
		beacons: map[string][]time.Time{}, lookups: map[string]*Window{}, repeats: map[normalKey]time.Time{},
		dirtyDomains: map[string]struct{}{}, peaks: map[int64]int{}, dirtyPeaks: map[int64]struct{}{},
	}
}

func (p *profile) learning() bool { return p.learned.IsZero() }

func (p *profile) dirty() bool {
	return p.dirtyDevice || len(p.dirtyDomains) > 0 || len(p.dirtyPeaks) > 0 || p.burst.grown
}

// hourOf returns the start of t's hour, unix ms.
func hourOf(t time.Time) int64 { return t.Truncate(time.Hour).UnixMilli() }

// profile returns the device's profile, from the database on first use; nil without an error for a device that is gone.
func (e *Engine) profile(ctx context.Context, id int64) (*profile, error) {
	if p := e.devices[id]; p != nil {
		return p, nil
	}
	p := newProfile(id)
	p.lastEvent = e.opt.Now()
	var row learningRow
	err := e.opt.DB.QueryRowContext(ctx, `SELECT learned_at, active_days, last_active_day FROM device WHERE id = ?`, id).
		Scan(&row.learned, &row.activeDays, &row.lastDay)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read device: %w", err)
	}
	p.activeDays = row.activeDays
	if row.learned != nil {
		p.learned = time.UnixMilli(*row.learned)
	}
	if row.lastDay != nil {
		p.lastDay = *row.lastDay
	}
	if err := e.loadDomains(ctx, p); err != nil {
		return nil, fmt.Errorf("read profile: %w", err)
	}
	if err := e.loadNormal(ctx, p); err != nil {
		return nil, fmt.Errorf("read what is normal: %w", err)
	}
	if err := e.loadPeaks(ctx, p); err != nil {
		return nil, fmt.Errorf("read what is usual: %w", err)
	}
	e.devices[id] = p
	return p, nil
}

func (e *Engine) loadDomains(ctx context.Context, p *profile) error {
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT domain, first_seen, last_seen FROM device_domain WHERE device_id = ?`, p.id)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	recently := e.opt.Now().Add(-(quietDays + 2) * day).UnixMilli()
	for rows.Next() {
		var (
			domain string
			k      known
		)
		if err := rows.Scan(&domain, &k.first, &k.last); err != nil {
			return err
		}
		p.domains[domain] = &k
		if k.first >= recently {
			p.newDays[e.date(time.UnixMilli(k.first), 0)]++
		}
	}
	return rows.Err()
}

func (e *Engine) loadPeaks(ctx context.Context, p *profile) error {
	peaks, err := selectAll(ctx, e.opt.DB, func(rows *sql.Rows) (k peak, err error) {
		return k, rows.Scan(&k.hour, &k.domains)
	}, `SELECT hour, domains FROM device_peak WHERE device_id = ? AND hour >= ?`, p.id, hourOf(e.opt.Now().Add(-keepFor)))
	for _, k := range peaks {
		p.peaks[k.hour] = k.domains
	}
	return err
}

func (e *Engine) loadNormal(ctx context.Context, p *profile) error {
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT kind, subject FROM normal WHERE device_id = ?`, p.id)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k normalKey
		if err := rows.Scan(&k.kind, &k.subject); err != nil {
			return err
		}
		p.normal[k] = struct{}{}
	}
	return rows.Err()
}

// observe puts an event into its device's profile and returns the signals it raised, new or once more, also next to an error.
func (e *Engine) observe(ctx context.Context, id int64, ev event.Event, domain string) (raised []signal, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	settings, err := e.currentLocked(ctx)
	if err != nil {
		return nil, err
	}
	p, err := e.profile(ctx, id)
	if err != nil || p == nil {
		return nil, err
	}
	o := observation{e: e, p: p, th: For(settings.Sensitivity), at: ev.Time, domain: domain}
	p.lastEvent = e.opt.Now()
	if ev.OwnDNS {
		// Apple devices look up Private Relay with the relay switched off too: that says nothing about the device.
		if provider, _, ok := owndns.Find(ev.Name); ok && provider.ID != owndns.PrivateRelay {
			refused := ev.Result == event.Blocked && !ev.Frozen
			if err := o.hitHourly(ctx, store.SignalBypass, provider.ID, detail{Refused: refused}); err != nil {
				return o.raised, err
			}
		}
	}
	// Also when it was blocked: the app is there, and it may know a way around.
	if provider, ok := vpnapi.Find(ev.Name); ok {
		if err := o.hitHourly(ctx, store.SignalVPN, provider.ID, detail{}); err != nil {
			return o.raised, err
		}
	}
	if ev.Frozen && ev.Passed == "" {
		if err := o.hitHourly(ctx, store.SignalFrozen, ev.Rule, detail{}); err != nil {
			return o.raised, err
		}
	}
	if !teaches(ev) {
		return o.raised, nil
	}
	changed := p.countDay(e.date(ev.Time, 0), ev.Time) || ev.Rcode == dns.RcodeSuccess
	err = o.detect(ctx, ev.Name, ev.Rcode)
	if err == nil && changed {
		p.pending++ // an event that failed is counted as lost by the caller already
	}
	return o.raised, err
}

// countDay notes that the device was active on a local day. It reports whether that changed the device.
func (p *profile) countDay(today int, at time.Time) bool {
	if today <= p.lastDay {
		return false
	}
	p.lastDay = today
	if p.learning() {
		if p.activeDays >= learnDays {
			p.learned = at
		} else {
			p.activeDays++
		}
	}
	p.dirtyDevice = true
	return true
}

// observation is one event on its way through the detectors.
type observation struct {
	e      *Engine
	p      *profile
	th     Thresholds
	at     time.Time
	domain string
	raised []signal
	// habits takes the hits of the backfill, nil for a live event. They go to no table and raise nothing.
	habits map[normalKey]habit
}

// detect runs a query for name through the detectors.
func (o *observation) detect(ctx context.Context, name string, rcode int) (err error) {
	switch rcode {
	case dns.RcodeSuccess:
		err = o.answered(ctx)
	case dns.RcodeNameError:
		err = o.nxDomain(ctx)
	}
	if err != nil {
		return err
	}
	if err := o.lookup(ctx, name); err != nil {
		return err
	}
	if rcode == dns.RcodeNameError {
		return nil // those make an nx_burst, and one cause must not pass for two
	}
	return o.domainBurst(ctx)
}

func (o *observation) hit(ctx context.Context, kind, subject string, d detail) error {
	if o.habits != nil {
		key, ts := normalKey{kind, subject}, o.at.UnixMilli()
		h, ok := o.habits[key]
		if !ok {
			h.first = ts
		}
		h.last = max(h.last, ts)
		o.habits[key] = h
		return nil
	}
	s, err := o.e.hit(ctx, o.p, kind, subject, d, o.at)
	if s != nil {
		o.raised = append(o.raised, *s)
	}
	return err
}

// hitHourly is hit for what every single query is: a device keeps retrying. A repeat within repeatAfter of the last one
// that went through is dropped before any database work.
func (o *observation) hitHourly(ctx context.Context, kind, subject string, d detail) error {
	key := normalKey{kind, subject}
	if o.repeated(key) {
		return nil
	}
	if err := o.hit(ctx, kind, subject, d); err != nil {
		return err
	}
	o.p.repeats[key] = o.at
	return nil
}

func (o *observation) repeated(key normalKey) bool {
	last, ok := o.p.repeats[key]
	return ok && o.at.Sub(last).Abs() < repeatAfter
}

// answered handles a name that exists: only those belong to the profile.
func (o *observation) answered(ctx context.Context) error {
	k := o.p.domains[o.domain]
	if k == nil {
		// Before the domain joins the profile: after a failure the next query must find it new again.
		if err := o.newDestination(ctx); err != nil {
			return err
		}
		k = &known{first: o.at.UnixMilli()}
		o.p.domains[o.domain] = k
		o.p.newDays[o.e.date(o.at, 0)]++
	}
	k.last = max(k.last, o.at.UnixMilli())
	k.added++
	o.p.dirtyDomains[o.domain] = struct{}{}
	return o.beacon(ctx, time.UnixMilli(k.first))
}

func (o *observation) newDestination(ctx context.Context) error {
	if o.p.learning() {
		return nil // everything is new
	}
	perDay := make([]int, 0, quietDays+1)
	for back := range quietDays + 1 {
		perDay = append(perDay, o.p.newDays[o.e.date(o.at, back)])
	}
	if !Quiet(perDay, o.th) {
		return nil
	}
	if other, err := o.e.knownElsewhere(ctx, o.p.id, o.domain, math.MaxInt64); err != nil || other {
		return err
	}
	return o.hit(ctx, store.SignalNewDestination, o.domain, detail{})
}

func (o *observation) beacon(ctx context.Context, first time.Time) error {
	beacons := o.p.beacons
	if o.at.Sub(first) >= beaconAge {
		delete(beacons, o.domain)
		return nil
	}
	times, tracked := beacons[o.domain]
	// The same call again (A, AAAA, HTTPS): neither worth a place nor another hit.
	if tracked && o.at.Sub(times[len(times)-1]).Abs() <= o.th.BeaconMerge {
		return nil
	}
	if !tracked && len(beacons) >= maxBeacons {
		evictOldest(beacons, func(t []time.Time) time.Time { return t[len(t)-1] })
	}
	times = append(times, o.at)
	if len(times) > maxBeaconTimes {
		times = slices.Delete(times, 0, len(times)-maxBeaconTimes)
	}
	beacons[o.domain] = times
	b, ok := Beacon(times, o.th)
	if !ok {
		return nil
	}
	// The backfill learns it all the same: the other device may be gone one day.
	if o.habits == nil {
		// New to the other one as well says nothing: two infected devices would excuse each other.
		if other, err := o.e.knownElsewhere(ctx, o.p.id, o.domain, o.at.Add(-beaconAge).UnixMilli()); err != nil || other {
			return err
		}
	}
	if err := o.hit(ctx, store.SignalBeacon, o.domain, detail{
		Count: b.Count, IntervalS: int64(b.Interval.Seconds()),
	}); err != nil {
		return err
	}
	delete(beacons, o.domain) // one run, one hit
	return nil
}

func (o *observation) nxDomain(ctx context.Context) error {
	if o.p.nx == nil {
		o.p.nx = NewWindow(NXBurstWindow)
	}
	n := o.p.nx.Add(o.domain, o.at)
	if !NXBurst(n, o.th) {
		return nil
	}
	if err := o.hit(ctx, store.SignalNXBurst, "", detail{Count: n, Examples: o.p.nx.Recent(examples)}); err != nil {
		return err
	}
	o.p.nx = nil // one burst, one hit
	return nil
}

func (o *observation) lookup(ctx context.Context, name string) error {
	if !DataLabel(name, o.domain) {
		return nil
	}
	w := o.p.lookups[o.domain]
	if w == nil {
		if len(o.p.lookups) >= maxLookups {
			evictOldest(o.p.lookups, (*Window).Newest)
		}
		w = NewWindow(LookupDataWindow)
		o.p.lookups[o.domain] = w
	}
	n := w.Add(name, o.at)
	if !LookupData(n, o.th) {
		return nil
	}
	if err := o.hit(ctx, store.SignalLookupData, o.domain, detail{Count: n}); err != nil {
		return err
	}
	delete(o.p.lookups, o.domain)
	return nil
}

// domainBurst compares how many domains the device asks for with what it usually does. Also while the device learns: too
// little known of it, a limit of its own holds.
func (o *observation) domainBurst(ctx context.Context) error {
	if o.habits != nil {
		return nil // no habit: it would silence the device for good
	}
	p := o.p
	if p.recent == nil {
		p.recent = NewWindow(DomainBurstWindow)
	}
	n, hour := p.recent.Add(o.domain, o.at), hourOf(o.at)
	if p.usual.hour != hour {
		p.usual.hour, p.usual.domains = hour, o.usual()
	}
	limit := BurstLimit(p.usual.domains, o.th)
	// Not all of a burst: it would be usual soon. A device that changed for good still gets there, step by step.
	if peak := min(n, limit); peak > p.peaks[hour] {
		p.peaks[hour] = peak
		p.dirtyPeaks[hour] = struct{}{}
	}
	if n < limit {
		if p.burst.closed {
			p.burst.closed = false
			delete(p.repeats, normalKey{store.SignalDomainBurst, ""})
		}
		return nil
	}
	d := detail{Count: n, Usual: p.usual.domains}
	if o.repeated(normalKey{store.SignalDomainBurst, ""}) {
		if p.burst.signal != 0 && n > p.burst.detail.Count {
			d.Examples = p.recent.Recent(examples)
			p.burst.detail, p.burst.last, p.burst.grown = d, o.at.UnixMilli(), true
		}
		return nil
	}
	d.Examples = p.recent.Recent(examples)
	before := len(o.raised)
	if err := o.hitHourly(ctx, store.SignalDomainBurst, "", d); err != nil {
		return err
	}
	p.burst = ongoing{detail: d}
	if len(o.raised) > before {
		p.burst.signal = o.raised[before].id
	}
	return nil
}

// usual is Usual of the hours before the present one.
func (o *observation) usual() int {
	present := hourOf(o.at)
	hours := slices.DeleteFunc(slices.Sorted(maps.Keys(o.p.peaks)), func(h int64) bool { return h >= present })
	hours = hours[max(0, len(hours)-recentHours):]
	perHour, perDay := make([]int, len(hours)), map[int]int{}
	for i, h := range hours {
		n, d := o.p.peaks[h], o.e.date(time.UnixMilli(h), 0)
		perHour[i], perDay[d] = n, max(perDay[d], n)
	}
	return Usual(perHour, slices.Collect(maps.Values(perDay)))
}

func evictOldest[V any](m map[string]V, newest func(V) time.Time) {
	var (
		oldest string
		at     time.Time
	)
	for k, v := range m {
		if t := newest(v); at.IsZero() || t.Before(at) {
			oldest, at = k, t
		}
	}
	delete(m, oldest)
}

// knownElsewhere says whether another device has the domain in its profile, written or not, and first asked for it at
// the latest at by, unix ms.
func (e *Engine) knownElsewhere(ctx context.Context, id int64, domain string, by int64) (bool, error) {
	for other, p := range e.devices {
		if k := p.domains[domain]; other != id && k != nil && k.first <= by {
			return true, nil
		}
	}
	var found bool
	err := e.opt.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_domain
		WHERE domain = ? AND device_id <> ? AND first_seen <= ?)`, domain, id, by).Scan(&found)
	return found, err
}

// flush is Flush for the worker, which has nobody to tell of a failure.
func (e *Engine) flush(ctx context.Context) {
	if err := e.Flush(ctx); err != nil {
		e.warn("writing device profiles failed", err)
	}
}

// Flush writes what changed in the profiles. After a failure the events since the last one count as lost; their
// changes stay in memory, so a database that recovers still gets them. The caller must not hold a transaction.
func (e *Engine) Flush(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var (
		dirty  []*profile
		events int
	)
	for _, p := range e.devices {
		if p.dirty() {
			dirty = append(dirty, p)
			events += p.pending
		}
	}
	if len(dirty) == 0 {
		return nil
	}
	var gone []int64
	err := e.tx(ctx, "write profiles", func(tx *sql.Tx) error {
		for _, p := range dirty {
			exists, err := p.write(ctx, tx)
			if err != nil {
				return err
			}
			if !exists {
				gone = append(gone, p.id)
			}
		}
		return nil
	})
	for _, p := range dirty {
		p.pending = 0
	}
	if err != nil {
		e.drop(events)
		return err
	}
	for _, p := range dirty {
		for d := range p.dirtyDomains {
			p.domains[d].added = 0
		}
		clear(p.dirtyDomains)
		clear(p.dirtyPeaks)
		p.burst.grown = false
		p.dirtyDevice = false
	}
	for _, id := range gone {
		delete(e.devices, id)
	}
	return nil
}

// write stores the changes; exists is false, and nothing is written, for a device deleted meanwhile.
func (p *profile) write(ctx context.Context, tx *sql.Tx) (exists bool, err error) {
	learned := sql.NullInt64{Int64: p.learned.UnixMilli(), Valid: !p.learning()}
	if exists, err := writeDevice(ctx, tx, p.id, p.activeDays, p.lastDay, learned); err != nil || !exists {
		return false, err
	}
	for d := range p.dirtyDomains {
		k := p.domains[d]
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT (device_id, domain) DO UPDATE SET
			first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen),
			queries = queries + excluded.queries`, p.id, d, k.first, k.last, k.added); err != nil {
			return false, err
		}
	}
	for hour := range p.dirtyPeaks {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_peak (device_id, hour, domains) VALUES (?, ?, ?)
			ON CONFLICT (device_id, hour) DO UPDATE SET domains = max(domains, excluded.domains)`,
			p.id, hour, p.peaks[hour]); err != nil {
			return false, err
		}
	}
	if p.burst.grown {
		raw, err := json.Marshal(p.burst.detail)
		if err != nil {
			return false, err
		}
		// Not one the owner has dealt with.
		if _, err := tx.ExecContext(ctx, `UPDATE signal SET detail = ?, last_seen = max(last_seen, ?)
			WHERE id = ? AND state IN (?, ?)`, string(raw), p.burst.last, p.burst.signal, store.SignalOpen,
			store.SignalEscalated); err != nil {
			return false, err
		}
	}
	return true, nil
}

func writeDevice(ctx context.Context, tx *sql.Tx, id int64, days, lastDay int, learned sql.NullInt64) (exists bool, err error) {
	res, err := tx.ExecContext(ctx, `UPDATE device SET active_days = max(active_days, ?),
		last_active_day = max(coalesce(last_active_day, 0), ?), learned_at = coalesce(learned_at, ?) WHERE id = ?`,
		days, lastDay, learned, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// sweep frees the memory of idle devices and of what is too old to matter.
func (e *Engine) sweep(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	oldestDay := e.date(now, quietDays+1)
	for id, p := range e.devices {
		if p.dirty() {
			continue // could not be written, so it lives only here
		}
		if now.Sub(p.lastEvent) >= idleAfter {
			delete(e.devices, id)
			continue
		}
		for d, k := range p.domains {
			if k.last < now.Add(-keepFor).UnixMilli() {
				delete(p.domains, d)
			}
		}
		for hour := range p.peaks {
			if hour < hourOf(now.Add(-keepFor)) {
				delete(p.peaks, hour)
			}
		}
		for d := range p.newDays {
			if d < oldestDay {
				delete(p.newDays, d)
			}
		}
		for d := range p.beacons {
			if k := p.domains[d]; k == nil || now.Sub(time.UnixMilli(k.first)) >= beaconAge {
				delete(p.beacons, d)
			}
		}
		for d, w := range p.lookups {
			if now.Sub(w.Newest()) > LookupDataWindow {
				delete(p.lookups, d)
			}
		}
		for key, at := range p.repeats {
			if now.Sub(at) >= repeatAfter {
				delete(p.repeats, key)
			}
		}
		if p.nx != nil && now.Sub(p.nx.Newest()) > NXBurstWindow {
			p.nx = nil
		}
		if p.recent != nil && now.Sub(p.recent.Newest()) > DomainBurstWindow {
			p.recent = nil
		}
	}
}

// logged is what the query log knows of one device.
type logged struct {
	days   map[int]struct{}
	p      *profile // never written, and its windows go with it
	habits map[normalKey]habit
}

// habit is when a detector first and last found something in the query log, unix ms.
type habit struct{ first, last int64 }

// backfill builds the profiles once from the query log, so that devices known before this engine do not start at
// nothing. What the detectors find in the log is normal: a device with enough days is watched at once. Interrupted, it
// starts over with the next Run: writing a row twice changes nothing.
func (e *Engine) backfill(ctx context.Context) error {
	if done, err := e.setting(ctx, keyBackfilled); err != nil || done != "" {
		return err
	}
	devices, err := e.readLog(ctx)
	if err != nil {
		return fmt.Errorf("read query log: %w", err)
	}
	for id, l := range devices {
		if err := e.tx(ctx, "backfill habits", func(tx *sql.Tx) error {
			for key, h := range l.habits {
				if err := learn(ctx, tx, id, key, h); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		names := make([]string, 0, len(l.p.domains))
		for d := range l.p.domains {
			names = append(names, d)
		}
		for chunk := range slices.Chunk(names, backfillWrite) {
			if err := e.tx(ctx, "backfill profile", func(tx *sql.Tx) error {
				for _, d := range chunk {
					if err := backfillDomain(ctx, tx, id, d, l.p.domains[d]); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}
	}
	now := e.opt.Now()
	return e.tx(ctx, "backfill devices", func(tx *sql.Tx) error {
		for id, l := range devices {
			lastDay := 0
			for d := range l.days {
				lastDay = max(lastDay, d)
			}
			learned := sql.NullInt64{Int64: now.UnixMilli(), Valid: len(l.days) >= learnDays}
			if _, err := writeDevice(ctx, tx, id, min(len(l.days), learnDays), lastDay, learned); err != nil {
				return err
			}
		}
		return setSetting(ctx, tx, keyBackfilled, "1")
	})
}

func backfillDomain(ctx context.Context, tx *sql.Tx, id int64, domain string, k *known) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries)
		SELECT ?1, ?2, ?3, ?4, ?5 WHERE EXISTS (SELECT 1 FROM device WHERE id = ?1)
		ON CONFLICT (device_id, domain) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen),
		last_seen = max(last_seen, excluded.last_seen), queries = max(queries, excluded.queries)`,
		id, domain, k.first, k.last, k.added)
	return err
}

func (e *Engine) readLog(ctx context.Context) (map[int64]*logged, error) {
	// Up to here only: what is logged from now on also waits in the queue.
	var last int64
	if err := e.opt.DB.QueryRowContext(ctx, `SELECT coalesce(max(id), 0) FROM query`).Scan(&last); err != nil {
		return nil, err
	}
	settings, err := e.current(ctx)
	if err != nil {
		return nil, err
	}
	th := For(settings.Sensitivity)
	devices := map[int64]*logged{}
	for after, more := (logPlace{ts: math.MinInt64}), true; more; {
		next, err := e.readLogChunk(ctx, devices, th, after, last)
		if err != nil {
			return nil, err
		}
		more, after = next != after, next
	}
	return devices, nil
}

// readLogChunk runs the rows behind a place, up to the id last, through the detectors. It returns the place of the last
// one, after itself for none. A row with a note is no habit: a list would have blocked it, or the owner answered it.
func (e *Engine) readLogChunk(ctx context.Context, devices map[int64]*logged, th Thresholds, after logPlace, last int64) (logPlace, error) {
	rows, err := e.opt.DB.QueryContext(ctx, `SELECT ts, id, device_id, name, rcode FROM query
		WHERE (ts, id) > (?, ?) AND id <= ? AND result = ? AND note = '' AND device_id IS NOT NULL ORDER BY ts, id LIMIT ?`,
		after.ts, after.id, last, store.ResultAllowed, backfillRead)
	if err != nil {
		return after, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			device int64
			name   string
			rcode  int
		)
		if err := rows.Scan(&after.ts, &after.id, &device, &name, &rcode); err != nil {
			return after, err
		}
		domain, ok := Registrable(name)
		if !ok || Under(name, e.opt.Local) {
			continue
		}
		l := devices[device]
		if l == nil {
			l = &logged{days: map[int]struct{}{}, p: newProfile(device), habits: map[normalKey]habit{}}
			devices[device] = l
		}
		o := observation{e: e, p: l.p, th: th, at: time.UnixMilli(after.ts), domain: domain, habits: l.habits}
		if rcode == dns.RcodeSuccess {
			l.days[e.date(o.at, 0)] = struct{}{}
		}
		if err := o.detect(ctx, name, rcode); err != nil {
			return after, err
		}
	}
	return after, rows.Err()
}

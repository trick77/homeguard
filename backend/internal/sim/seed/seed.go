// Package seed writes a week of invented query log into a fresh database, so that the behaviour engine knows the
// simulated devices at its first start instead of learning them for seven days.
package seed

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/device"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/silent"
	"github.com/trick77/homeguard/internal/sim/world"
	"github.com/trick77/homeguard/internal/store"
)

// TodayTemp is the index of the temporary address (world.Device.Temp) an Apple device has today. On the i-th of the
// past days it had the i-th.
const TodayTemp = pastDays

const (
	// pastDays is how many days before today have queries. With today they are the seven the engine learns from.
	pastDays = 6
	// retention is how long the product keeps a query.
	retention = 7 * 24 * time.Hour
	// slotRetention is how long it keeps the counters per 10 minutes.
	slotRetention = 48 * time.Hour
	// keyBackfilled is the setting the engine leaves once it has read the query log.
	keyBackfilled = "behaviour_backfilled"
	// keyLastList is the setting with the highest list id ever given.
	keyLastList = "last_list_id"

	// stream is the first half of each device's random seed, the second is its index.
	stream = 0x73656564

	maxDurationMS = 40
)

// Lists holds the URLs of the lists, one of each class but allow.
type Lists struct{ AdsURL, ThreatURL, ResolversURL, EnginesURL string }

// query is one row of the query log.
type query struct {
	ts         int64 // unix ms
	device     int   // index in world.All
	client     netip.Addr
	name       string
	qtype      uint16
	blocked    bool // by the ads list
	cached     bool
	rcode      int
	answer     netip.Addr // the zero Addr for none
	durationMS int
}

// found returns the domain that the query makes part of the device's profile, false for none: as the engine sees it,
// blocked queries, names that do not exist and the home network's own do not count.
func (q query) found() (domain string, ok bool) {
	if q.blocked || q.rcode != dns.RcodeSuccess || behaviour.Under(q.name, []string{world.LocalDomain}) {
		return "", false
	}
	return behaviour.Registrable(q.name)
}

// Write creates the database at dbPath and seeds it. It fails when the file already holds devices or the setting
// behaviour_backfilled (key "behaviour_backfilled" in table setting).
func Write(ctx context.Context, dbPath string, w *world.World, now time.Time, lists Lists) (err error) {
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("seed: close database: %w", cerr)
		}
	}()
	if err := write(ctx, st.DB, w, now, lists); err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	return nil
}

// Known returns what a seeded database at dbPath knows from earlier runs: the index of the phone's latest temporary
// address, TodayTemp when there was no rotation, and whether the guest was there. It only reads, but opens the database
// as the product does, migrations included; the product must not run yet.
func Known(ctx context.Context, dbPath string, w *world.World) (tempStart int, guest bool, err error) {
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return 0, false, fmt.Errorf("read kept data: %w", err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("read kept data: close database: %w", cerr)
		}
	}()
	// Today's own may be missing, seeded shortly after midnight: the search begins with the one after it.
	for tempStart = TodayTemp; ; tempStart++ {
		var next bool
		if err := st.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_addr WHERE ip = ?)`,
			w.Phone().Temp(tempStart+1).String()).Scan(&next); err != nil {
			return 0, false, fmt.Errorf("read kept data: addresses of the phone: %w", err)
		}
		if !next {
			break
		}
	}
	g := w.Guest
	if err := st.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device WHERE mac = ?)
		OR EXISTS (SELECT 1 FROM device_addr WHERE ip IN (?, ?))`,
		g.MAC, g.V4.String(), g.V6.String()).Scan(&guest); err != nil {
		return 0, false, fmt.Errorf("read kept data: the guest: %w", err)
	}
	return tempStart, guest, nil
}

func write(ctx context.Context, db *sql.DB, w *world.World, now time.Time, lists Lists) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var used bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device)
		OR EXISTS (SELECT 1 FROM setting WHERE key = ?)`, keyBackfilled).Scan(&used); err != nil {
		return fmt.Errorf("look for earlier data: %w", err)
	}
	if used {
		return errors.New("the database is in use already, a fresh one is needed")
	}

	adsList, err := insertLists(ctx, tx, lists)
	if err != nil {
		return fmt.Errorf("insert lists: %w", err)
	}
	var all []query
	for i, d := range w.All() {
		own := history(w, i, d, now)
		if err := insertDevice(ctx, tx, i, d, own); err != nil {
			return fmt.Errorf("insert device %s: %w", d.Name, err)
		}
		if err := insertPeaks(ctx, tx, i, own); err != nil {
			return fmt.Errorf("insert what is usual for %s: %w", d.Name, err)
		}
		all = append(all, own...)
	}
	// Stable: queries of the same millisecond stay in the order of the devices.
	slices.SortStableFunc(all, byTime)
	if err := insertQueries(ctx, tx, all, adsList); err != nil {
		return err
	}
	// The product counts the hours while it logs and never from the log.
	if _, err := tx.ExecContext(ctx, `INSERT INTO query_hour (hour, result, cached, count)
		SELECT ts - ts % ?, result, cached, count(*) FROM query GROUP BY 1, 2, 3`,
		time.Hour.Milliseconds()); err != nil {
		return fmt.Errorf("count hours: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_hour (hour, device_id, queries, blocked)
		SELECT ts - ts % ?1, device_id, count(*), count(*) FILTER (WHERE result <> ?2) FROM query GROUP BY 1, 2`,
		time.Hour.Milliseconds(), store.ResultAllowed); err != nil {
		return fmt.Errorf("count the devices' hours: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO blocked_hour (hour, name, result, count)
		SELECT ts - ts % ?1, name, result, count(*) FROM query WHERE result <> ?2 GROUP BY 1, 2, 3`,
		time.Hour.Milliseconds(), store.ResultAllowed); err != nil {
		return fmt.Errorf("count blocked names: %w", err)
	}
	if err := insertStats(ctx, tx, all, adsList); err != nil {
		return fmt.Errorf("count statistics: %w", err)
	}
	if err := insertSlots(ctx, tx, all, now); err != nil {
		return fmt.Errorf("count slots: %w", err)
	}
	// Around for days and seen just now: without that homeguard would take a day to say that it never asks.
	if _, err := tx.ExecContext(ctx, `INSERT INTO neighbour (mac, ip, first_seen, last_seen) VALUES (?, ?, ?, ?)`,
		world.Silent.MAC, world.Silent.V4.String(), now.AddDate(0, 0, -pastDays).UnixMilli(), now.UnixMilli()); err != nil {
		return fmt.Errorf("insert the silent device: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)`,
		silent.KeyLooked, strconv.FormatInt(now.UnixMilli(), 10)); err != nil {
		return fmt.Errorf("insert when somebody looked last: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func byTime(a, b query) int { return cmp.Compare(a.ts, b.ts) }

// deviceID returns the database's id of the device with that index.
func deviceID(index int) int { return index + 1 }

// insertLists adds the lists as the product does when the owner adds them by URL, not loaded yet. It returns the
// id of the ads list.
func insertLists(ctx context.Context, tx *sql.Tx, lists Lists) (ads int64, err error) {
	insert := func(url, class string) (id int64, err error) {
		err = tx.QueryRowContext(ctx, `INSERT INTO list (url, class, name, enabled) VALUES (?, ?, ?, 1) RETURNING id`,
			url, class, "Simulated "+class).Scan(&id)
		return id, err
	}
	if ads, err = insert(lists.AdsURL, store.ClassNuisance); err != nil {
		return 0, err
	}
	if _, err = insert(lists.ThreatURL, store.ClassThreat); err != nil {
		return 0, err
	}
	if _, err = insert(lists.ResolversURL, string(filter.Resolvers)); err != nil {
		return 0, err
	}
	last, err := insert(lists.EnginesURL, string(filter.Engines))
	if err != nil {
		return 0, err
	}
	// An ads list is on where a policy uses it, the others are in no policy.
	if _, err := tx.ExecContext(ctx, `INSERT INTO policy_list (policy_id, list_id) VALUES (?, ?)`,
		filter.DefaultPolicy, ads); err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)`,
		keyLastList, strconv.FormatInt(last, 10))
	return ads, err
}

// insertDevice writes a device and its addresses; queries are its own, in the order of time.
func insertDevice(ctx context.Context, tx *sql.Tx, index int, d *world.Device, queries []query) error {
	first, last := queries[0].ts, queries[len(queries)-1].ts
	blocked := 0
	usedAt := map[netip.Addr]int64{}
	for _, q := range queries {
		usedAt[q.client] = q.ts
		if q.blocked {
			blocked++
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO device (id, mac, name, first_seen, last_seen, queries, blocked)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, deviceID(index), d.MAC, d.Name+"."+world.LocalDomain, first, last, len(queries),
		blocked); err != nil {
		return err
	}
	// Without it the device's profile would not hold for its first question: the neighbour table knows the MAC, and then
	// that alone decides.
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined)
		VALUES (?, ?, ?, ?, ?)`, d.MAC, deviceID(index), first, last, device.JoinedSeen); err != nil {
		return err
	}
	// An Apple device keeps its stable IPv6 address to itself but for the first moment.
	addrs := d.Addrs()
	for _, addr := range addrs {
		if _, ok := usedAt[addr]; !ok {
			usedAt[addr] = first
		}
	}
	for i := range TodayTemp + 1 {
		if temp := d.Temp(i); temp.IsValid() {
			addrs = append(addrs, temp)
		}
	}
	for _, addr := range addrs {
		at, ok := usedAt[addr]
		if !ok {
			continue // today's, shortly after midnight
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_addr (ip, device_id, last_seen) VALUES (?, ?, ?)`,
			addr.String(), deviceID(index), at); err != nil {
			return err
		}
	}
	return nil
}

// insertPeaks writes what the product notes of every hour as it goes, and never from the log: the most domains the
// device asked for within the window of a burst. Its queries are in the order of time.
func insertPeaks(ctx context.Context, tx *sql.Tx, index int, queries []query) error {
	window, peaks := behaviour.NewWindow(behaviour.DomainBurstWindow), map[int64]int{}
	for _, q := range queries {
		domain, ok := behaviour.Registrable(q.name)
		if !ok || q.blocked || behaviour.Under(q.name, []string{world.LocalDomain}) {
			continue
		}
		hour := q.ts - q.ts%time.Hour.Milliseconds()
		peaks[hour] = max(peaks[hour], window.Add(domain, time.UnixMilli(q.ts)))
	}
	for hour, domains := range peaks {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_peak (device_id, hour, domains) VALUES (?, ?, ?)`,
			deviceID(index), hour, domains); err != nil {
			return err
		}
	}
	return nil
}

// insertQueries writes the log. A name is on the ads list itself, so the rule that blocks it is the name.
func insertQueries(ctx context.Context, tx *sql.Tx, queries []query, adsList int64) error {
	ins, err := tx.PrepareContext(ctx, `INSERT INTO query
		(ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule, answer_ip, duration_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, nullif(?, 0), ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare query: %w", err)
	}
	defer func() { _ = ins.Close() }()
	for _, q := range queries {
		result, list, rule, answer := store.ResultAllowed, int64(0), "", ""
		if q.blocked {
			result, list, rule = store.ResultBlocked, adsList, q.name
		}
		if q.answer.IsValid() {
			answer = q.answer.String()
		}
		if _, err := ins.ExecContext(ctx, q.ts, deviceID(q.device), q.client.String(), q.name, int64(q.qtype), result,
			q.cached, q.rcode, list, rule, answer, q.durationMS); err != nil {
			return fmt.Errorf("insert query: %w", err)
		}
	}
	return nil
}

// insertStats writes the counters the query log keeps in stat_hour. None of the seeded queries is rewritten: what is
// not blocked and the cache did not answer, an upstream did.
func insertStats(ctx context.Context, tx *sql.Tx, queries []query, adsList int64) error {
	type statKey struct {
		hour      int64
		kind, key string
	}
	stats := make(map[statKey]int)
	for _, q := range queries {
		add := func(kind, key string) { stats[statKey{q.ts - q.ts%time.Hour.Milliseconds(), kind, key}]++ }
		add(store.StatQtype, strconv.Itoa(int(q.qtype)))
		add(store.StatRcode, strconv.Itoa(q.rcode))
		add(store.StatName, q.name)
		class := strconv.FormatInt(store.TimeClass(int64(q.durationMS)), 10)
		switch {
		case q.blocked: // before the cache and the upstream, so its time counts for neither
			add(store.StatBlocked, strconv.FormatInt(adsList, 10))
		case q.cached:
			add(store.StatTimeCache, class)
		default:
			add(store.StatTimeUpstream, class)
		}
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO stat_hour (hour, kind, key, count) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	for k, n := range stats {
		if _, err := ins.ExecContext(ctx, k.hour, k.kind, k.key, n); err != nil {
			return err
		}
	}
	return nil
}

// insertSlots writes the counters the query log keeps in stat_slot, of the slots it would not have deleted by now.
func insertSlots(ctx context.Context, tx *sql.Tx, queries []query, now time.Time) error {
	type slotKey struct {
		slot      int64
		kind, key string
	}
	oldest := now.Add(-slotRetention).UnixMilli()
	slots := make(map[slotKey]int)
	for _, q := range queries {
		slot := q.ts - q.ts%store.Slot.Milliseconds()
		if slot < oldest {
			continue
		}
		add := func(kind, key string) { slots[slotKey{slot, kind, key}]++ }
		class := strconv.FormatInt(store.TimeClass(int64(q.durationMS)), 10)
		switch {
		case q.blocked: // its time counts for neither, as in insertStats
			add(store.SlotBlocked, "")
		case q.cached:
			add(store.SlotAllowed, "")
			add(store.SlotAllowedCached, "")
			add(store.SlotTimeCache, class)
		default:
			add(store.SlotAllowed, "")
			add(store.SlotTimeUpstream, class)
		}
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO stat_slot (slot, kind, key, count) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }()
	for k, n := range slots {
		if _, err := ins.ExecContext(ctx, k.slot, k.kind, k.key, n); err != nil {
			return err
		}
	}
	return nil
}

// history plays the mix of a device from six days before now up to now and returns its queries in the order of time.
func history(w *world.World, index int, d *world.Device, now time.Time) []query {
	g := &generator{
		w:      w,
		r:      rand.New(rand.NewPCG(stream, uint64(index))), //nolint:gosec // reproducible on purpose, no secret
		device: index,
		d:      d,
	}
	y, m, today := now.Date()
	midnight := func(day int) time.Time { return time.Date(y, m, today-pastDays+day, 0, 0, 0, 0, now.Location()) }
	first := midnight(0)
	// With the hour gained in autumn the first day may begin before what the product keeps.
	if oldest := now.Add(-retention); first.Before(oldest) {
		first = oldest.Add(time.Millisecond) // ts drops the fraction of a millisecond
	}

	var mix *world.Mix
	if d.Quiet {
		// One mix for the whole time: another one every day would break the rhythm of its check-in.
		mix = w.NewMix(d, g.r)
		g.play(mix, first, now, d.V4)
	} else {
		some := *d
		some.Names = nil
		from := first
		for day, names := range introductions(d) {
			next := midnight(day + 1)
			some.Names = append(some.Names, names...)
			views := g.play(w.NewMix(&some, g.r), from, next.Add(-time.Millisecond), d.V4, address6(d, day))
			g.introduce(names, from, views)
			from = next
		}
		mix = w.NewMix(d, g.r)
		g.play(mix, from, now, d.V4, address6(d, TodayTemp))
	}
	g.askToday(mix, midnight(pastDays), now)
	slices.SortStableFunc(g.queries, byTime)
	return g.queries
}

// address6 returns the IPv6 address a dual-stack device asks from on a day, today being TodayTemp.
func address6(d *world.Device, day int) netip.Addr {
	if d.Apple {
		return d.Temp(day)
	}
	return d.V6
}

// introductions returns the names a device that is not quiet asks for the first time on each of the past days. It finds
// new domains every day, or it would count as quiet: more than behaviour.Thresholds.QuietPerDay at the normal level on
// each, and on the first day, with three eighths of them all, at every level. There are too few for that on all six.
func introductions(d *world.Device) [pastDays][]string {
	var days [pastDays][]string
	domains := d.Domains()
	first := len(domains) * 3 / 8
	for _, name := range d.Names {
		domain, ok := behaviour.Registrable(name)
		if !ok {
			continue
		}
		day := 0
		if i := slices.Index(domains, domain) - first; i >= 0 {
			day = 1 + i*(pastDays-1)/(len(domains)-first)
		}
		days[day] = append(days[day], name)
	}
	return days
}

// generator draws the queries of one device.
type generator struct {
	w       *world.World
	r       *rand.Rand
	device  int
	d       *world.Device
	queries []query
}

// view is what a page view asked for one of its everyday names, and from where.
type view struct {
	at        time.Time
	client    netip.Addr
	questions []world.Question
}

// play puts a mix on the time line from from to to, both included, thinned to the device's activity. Each step comes
// from one of the clients. It returns the page views.
func (g *generator) play(m *world.Mix, from, to time.Time, clients ...netip.Addr) []view {
	var views []view
	for at := from; ; {
		s := m.Next()
		if at = at.Add(s.Pause); at.After(to) {
			return views
		}
		activity := world.Activity(g.d, at)
		if !s.Background && activity <= world.BackgroundOnly || g.r.Float64() >= activity {
			continue
		}
		client := clients[g.r.IntN(len(clients))]
		g.ask(at, to, client, s.Questions)
		if s.Background {
			continue
		}
		v := view{at: at, client: client}
		for _, q := range s.Questions {
			if q.Kind == world.Everyday && (v.questions == nil || q.Name == v.questions[0].Name) {
				v.questions = append(v.questions, q)
			}
		}
		if v.questions != nil {
			views = append(views, v)
		}
	}
}

// introduce makes sure that the device asks on the day that began at from for all domains it is to find on it: the mix
// asks for a rare name only now and then. One that did not come up joins one of the day's views. There are some every
// day, in the evening every device is in use.
func (g *generator) introduce(names []string, from time.Time, views []view) {
	met := map[string]bool{}
	for _, q := range g.queries {
		if domain, ok := q.found(); ok && q.ts >= from.UnixMilli() {
			met[domain] = true
		}
	}
	for _, name := range names {
		domain, _ := behaviour.Registrable(name)
		if met[domain] {
			continue
		}
		met[domain] = true
		v := views[g.r.IntN(len(views))]
		questions := slices.Clone(v.questions)
		for i := range questions {
			questions[i].Name = name
		}
		g.ask(v.at, v.at.Add(time.Hour), v.client, questions)
	}
}

// askToday makes sure that the device got an answer today, however early it is: today is the seventh day of learning.
func (g *generator) askToday(m *world.Mix, midnight, now time.Time) {
	for _, q := range g.queries {
		if _, ok := q.found(); ok && q.ts >= midnight.UnixMilli() {
			return
		}
	}
	for {
		// Not the check-in, it has its rhythm.
		if s := m.Next(); s.Background && s.Questions[0].Kind == world.Everyday {
			at := midnight.Add(time.Duration(g.r.Int64N(int64(now.Sub(midnight)) + 1)))
			g.ask(at, now, g.d.V4, s.Questions)
			return
		}
	}
}

// ask adds the queries of a step that begins at at, without those after to.
func (g *generator) ask(at, to time.Time, client netip.Addr, questions []world.Question) {
	for _, question := range questions {
		asked := at.Add(question.After)
		if asked.After(to) {
			continue
		}
		q := query{
			ts: asked.UnixMilli(), device: g.device, client: client, name: question.Name, qtype: question.Qtype,
			blocked: question.Kind == world.Ad,
		}
		if !q.blocked { // a blocked one is answered at once, without the cache and without an address
			q.rcode, q.answer = answer(g.w, question)
			q.cached = g.r.IntN(10) < 3
			q.durationMS = 1 + g.r.IntN(maxDurationMS)
		}
		g.queries = append(g.queries, q)
	}
}

// answer returns what the world's name servers say to a question that is not blocked; the zero Addr for no address.
func answer(w *world.World, q world.Question) (rcode int, addr netip.Addr) {
	var v4, v6 netip.Addr
	switch q.Kind {
	case world.NX:
		return dns.RcodeNameError, netip.Addr{}
	case world.Local:
		var ok bool
		if v4, v6, ok = w.LocalAddr(q.Name); !ok {
			return dns.RcodeNameError, netip.Addr{}
		}
	case world.Everyday, world.CheckIn:
		v4, v6 = world.Addr4(q.Name), world.Addr6(q.Name)
	case world.Reverse, world.Ad: // a name, and nothing that gets here
	}
	switch q.Qtype {
	case dns.TypeA:
		return dns.RcodeSuccess, v4
	case dns.TypeAAAA:
		return dns.RcodeSuccess, v6
	}
	return dns.RcodeSuccess, netip.Addr{}
}

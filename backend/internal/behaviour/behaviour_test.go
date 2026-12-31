package behaviour

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/store"
)

type message struct {
	device      int64
	title, body string
}

func (m message) String() string { return fmt.Sprintf("%d %s: %s", m.device, m.title, m.body) }

// rig is an engine on a real database, with fakes that note what they are asked. Address 192.0.2.N is device N.
// It lives in a synctest bubble: synctest.Wait returns once everything recorded is worked, and time is the bubble's.
type rig struct {
	t    *testing.T
	db   *sql.DB
	opt  Options
	e    *Engine
	stop func()

	// What the fakes were told and asked, also by a transaction that failed. The table told holds the messages that count.
	opened, sent notes[message]
	woken        atomic.Int64
	names        notes[string]
	registered   map[string]time.Time // set before start

	mu     sync.Mutex
	queued int // messages, by Digest and OpenIncident
	fail   error
}

// answers sets what Digest and OpenIncident return from now on.
func (r *rig) answers(queued int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queued, r.fail = queued, err
}

func (r *rig) answer() (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.queued, r.fail
}

// tell queues a message in the engine's transaction, as the real ones do.
func (r *rig) tell(ctx context.Context, tx *sql.Tx, queued int, title, body string) error {
	if queued == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO told (title, body) VALUES (?, ?)`, title, body)
	return err
}

// inMemory says whether the engine holds a device, and whether its profile has a domain.
func (r *rig) inMemory(device int64, domain string) (held, has bool) {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	p := r.e.devices[device]
	return p != nil, p != nil && p.domains[domain] != nil
}

// notes is a list two goroutines share.
type notes[T any] struct {
	mu    sync.Mutex
	items []T
}

func (n *notes[T]) add(item T) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.items = append(n.items, item)
}

func (n *notes[T]) all() []T {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.items)
}

// inBubble runs f with a rig whose clock says noon, UTC. Devices 1 and 2 are watched, 3 is new.
func inBubble(t *testing.T, f func(t *testing.T, r *rig)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(12 * time.Hour)
		st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
		if err != nil {
			t.Fatal(err)
		}
		// Two connections in each other's way sleep inside SQLite, on the bubble's clock. That stands still while another
		// goroutine waits for the engine's lock, for good if the sleeper holds it.
		st.DB.SetMaxOpenConns(1)
		r := &rig{t: t, db: st.DB, queued: 1, registered: map[string]time.Time{}}
		r.opt = Options{
			DB: st.DB, Log: slog.New(slog.DiscardHandler), Location: time.UTC, Local: []string{"Home.Example."},
			Device: func(_ context.Context, ip netip.Addr, _ time.Time) (int64, error) { return int64(ip.As4()[3]), nil },
			OpenIncident: func(ctx context.Context, tx *sql.Tx, id int64, title, body string, at time.Time) (int64, bool, error) {
				r.opened.add(message{id, title, body})
				queued, err := r.answer()
				if err != nil {
					return 0, false, err
				}
				if err := r.tell(ctx, tx, queued, title, body); err != nil {
					return 0, false, err
				}
				var incident int64
				err = tx.QueryRowContext(ctx, `INSERT INTO incident
					(device_id, indicator, kind, class, state, count, first_seen, last_seen)
					VALUES (?1, 'behaviour', 'behaviour', 'threat', 'open', 1, ?2, ?2)
					ON CONFLICT (device_id, indicator) WHERE state = 'open' DO UPDATE SET count = count + 1,
					last_seen = max(last_seen, excluded.last_seen) RETURNING id`,
					id, at.UnixMilli()).Scan(&incident)
				return incident, queued > 0, err
			},
			Digest: func(ctx context.Context, tx *sql.Tx, title, body string) (int, error) {
				r.sent.add(message{0, title, body})
				queued, err := r.answer()
				if err != nil {
					return 0, err
				}
				return queued, r.tell(ctx, tx, queued, title, body)
			},
			Wake: func() { r.woken.Add(1) },
			Registered: func(_ context.Context, domain string) (time.Time, bool, error) {
				r.names.add(domain)
				at, ok := r.registered[domain]
				return at, ok, nil
			},
		}
		for id := 1; id <= 3; id++ {
			r.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (?, ?, 1, 1)`, id, fmt.Sprintf("device %d", id))
		}
		r.exec(`UPDATE device SET active_days = 7, learned_at = 1 WHERE id < 3`)
		r.exec(`INSERT INTO setting (key, value) VALUES (?, '1'), (?, 'false')`, keyBackfilled, keyWeeklySummary)
		r.exec(`CREATE TABLE told (title TEXT, body TEXT)`)
		defer func() {
			if r.stop != nil {
				r.stop()
			}
			_ = st.Close()
		}()
		f(t, r)
	})
}

// start runs a new engine; r.stop ends it.
func (r *rig) start() {
	r.t.Helper()
	r.e = New(r.opt)
	ctx, cancel := context.WithCancel(r.t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.e.Run(ctx) }()
	r.stop = func() { cancel(); <-done; r.stop = nil }
	synctest.Wait()
}

func (r *rig) exec(query string, args ...any) {
	r.t.Helper()
	if _, err := r.db.ExecContext(r.t.Context(), query, args...); err != nil {
		r.t.Fatalf("%s: %v", query, err)
	}
}

func (r *rig) want(n int64, query string, args ...any) {
	r.t.Helper()
	var got int64
	if err := r.db.QueryRowContext(r.t.Context(), query, args...).Scan(&got); err != nil {
		r.t.Fatalf("%s: %v", query, err)
	}
	if got != n {
		r.t.Errorf("%s %v = %d, want %d", query, args, got, n)
	}
}

func (r *rig) must(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

func query(device byte, name string, at time.Time) event.Event {
	return event.Event{Time: at, Client: netip.AddrFrom4([4]byte{192, 0, 2, device}), Name: name, Result: event.Allowed}
}

// record hands events to the engine and waits until they are worked.
func (r *rig) record(events ...event.Event) {
	r.t.Helper()
	for _, ev := range events {
		r.e.Record(ev)
	}
	synctest.Wait()
	if n, _ := r.e.Dropped(); n != 0 {
		r.t.Fatalf("%d events dropped", n)
	}
}

// signals returns "kind subject state count" of a device's signals, in the order they came.
func (r *rig) signals(device int) []string {
	r.t.Helper()
	rows, err := r.db.QueryContext(r.t.Context(), `SELECT kind, subject, state, count FROM signal WHERE device_id = ? ORDER BY id`, device)
	r.must(err)
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var kind, subject, state string
		var n int
		r.must(rows.Scan(&kind, &subject, &state, &n))
		out = append(out, fmt.Sprintf("%s %s %s %d", kind, subject, state, n))
	}
	r.must(rows.Err())
	return out
}

func (r *rig) wantSignals(device int, want ...string) {
	r.t.Helper()
	if got := r.signals(device); !slices.Equal(got, want) {
		r.t.Errorf("signals of device %d:\n%s\nwant\n%s", device, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func (r *rig) signalID(kind string) (id int64) {
	r.t.Helper()
	r.must(r.db.QueryRowContext(r.t.Context(), `SELECT max(id) FROM signal WHERE kind = ?`, kind).Scan(&id))
	return id
}

func burst(device byte, end time.Time) []event.Event {
	events := make([]event.Event, 30)
	for i := range events {
		events[i] = query(device, fmt.Sprintf("www.gone%d.example", i), end.Add(time.Duration(i-29)*time.Second))
		events[i].Rcode = dns.RcodeNameError
	}
	return events
}

func lookups(device byte, domain string, end time.Time) []event.Event {
	events := make([]event.Event, 40)
	for i := range events {
		events[i] = query(device, fmt.Sprintf("a7k2m9x4q1z8b5n3c6v0d%04d.%s", i, domain), end.Add(time.Duration(i-39)*time.Second))
	}
	return events
}

func beacon(device byte, domain string, end time.Time) []event.Event {
	events := make([]event.Event, 13)
	for i := range events {
		events[i] = query(device, "cc."+domain, end.Add(time.Duration(i-12)*10*time.Minute))
	}
	return events
}

// knows puts domains into a device's profile as old ones, before the engine reads it.
func (r *rig) knows(device int, first time.Time, domains ...string) {
	r.t.Helper()
	for _, d := range domains {
		r.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries) VALUES (?1, ?2, ?3, ?3, 1)`,
			device, d, first.UnixMilli())
	}
}

// old stores for domains that they were registered long ago.
func (r *rig) old(domains ...string) {
	r.t.Helper()
	for _, d := range domains {
		r.exec(`INSERT INTO domain_age (domain, registered_at, checked_at) VALUES (?, ?, ?)`,
			d, time.Now().Add(-900*day).UnixMilli(), time.Now().UnixMilli())
	}
}

func TestLearning(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.start()
		today := time.Now()
		for d := range 7 {
			at := today.AddDate(0, 0, d-7)
			r.record(burst(3, at)...)
			r.record(query(3, "known.example", at), query(3, fmt.Sprintf("day%d.example", d), at.Add(time.Hour)))
		}
		r.record(lookups(3, "data.example", today.AddDate(0, 0, -1).Add(time.Hour))...)
		time.Sleep(flushEvery)
		synctest.Wait()
		r.want(7, `SELECT active_days FROM device WHERE id = 3 AND learned_at IS NULL`)
		r.wantSignals(3)
		r.want(2, `SELECT count(*) FROM normal WHERE device_id = 3 AND source = 'learned'`)
		r.want(today.AddDate(0, 0, -1).UnixMilli(), `SELECT last_seen FROM normal WHERE kind = 'nx_burst'`)

		// The eighth day: what it learned stays normal, all else stands out.
		r.record(burst(3, today)...)
		r.record(lookups(3, "data.example", today)...)
		r.wantSignals(3)
		r.want(today.UnixMilli(), `SELECT last_seen FROM normal WHERE kind = 'nx_burst'`)
		r.record(query(3, "www.new.example", today))
		r.wantSignals(3, "new_destination new.example open 1")
		time.Sleep(flushEvery)
		synctest.Wait()
		r.want(7, `SELECT active_days FROM device WHERE id = 3 AND learned_at IS NOT NULL`)
		r.want(7, `SELECT queries FROM device_domain WHERE domain = 'known.example'`)
	})
}

func TestSignals(t *testing.T) {
	for _, c := range []struct {
		name   string
		events func(now time.Time) []event.Event
		// old is in the profile, so that the domain is no new destination.
		old    string
		want   string
		reason string
	}{
		{"new destination", func(now time.Time) []event.Event { return []event.Event{query(1, "a.new.co.uk", now)} }, "",
			"new_destination new.co.uk open 1", "Asked for new.co.uk, which no device here asked for before."},
		{"beacon", func(now time.Time) []event.Event { return beacon(1, "c2.com", now) }, "c2.com",
			"beacon c2.com open 1", "Asked for c2.com 13 times, regularly every 10 minutes."},
		{"nx burst", func(now time.Time) []event.Event { return burst(1, now) }, "",
			"nx_burst  open 1", "Asked for 30 names that do not exist within 10 minutes, such as gone29.example, gone28.example, gone27.example."},
		{"lookup data", func(now time.Time) []event.Event { return lookups(1, "tunnel.com", now) }, "tunnel.com",
			"lookup_data tunnel.com open 1", "Asked for 40 long random names under tunnel.com within 1 hour, which can carry data out."},
	} {
		t.Run(c.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				now := time.Now()
				if c.old != "" {
					r.knows(1, now.Add(-3*day), c.old)
				}
				r.start()
				r.record(c.events(now)...)
				r.wantSignals(1, c.want)
				var kind, subject, detail string
				r.must(r.db.QueryRowContext(t.Context(), `SELECT kind, subject, detail FROM signal`).Scan(&kind, &subject, &detail))
				if got := Reason(kind, subject, detail); got != c.reason {
					t.Errorf("reason = %q, want %q", got, c.reason)
				}
			})
		})
		t.Run(c.name+" not looked at", func(t *testing.T) {
			inBubble(t, func(_ *testing.T, r *rig) {
				r.start()
				for _, ev := range c.events(time.Now()) {
					blocked, local := ev, ev
					blocked.Result = event.ThreatBlocked
					local.Name += ".home.example"
					r.record(blocked, local)
				}
				r.record(query(2, "marker.com", time.Now()))
				r.wantSignals(2, "new_destination marker.com open 1")
				r.wantSignals(1)
			})
		})
	}
}

func TestReason(t *testing.T) {
	for _, c := range []struct{ kind, detail, want string }{
		{store.SignalBeacon, `{"count":30,"interval_s":60}`, "Asked for a.example 30 times, regularly every minute."},
		{store.SignalBeacon, `{"count":300,"interval_s":45,"span_s":7000}`, "Asked for a.example 300 times, regularly every 45 seconds."}, // an older release's
		{store.SignalBeacon, `x`, "Asked for a.example at regular intervals."},
		{store.SignalNXBurst, `{}`, "Asked for many names that do not exist."},
		{store.SignalLookupData, ``, "Asked for long random names under a.example, which can carry data out."},
		{store.SignalYoungDestination, `{}`, "Asked for a.example, which was registered only recently."},
		{store.SignalYoungDestination, `{"registered":"2026-12-01"}`, "Asked for a.example, which was registered only on 2026-12-01."},
		{"other", `{}`, "Behaved unusually."},
	} {
		if got := Reason(c.kind, "a.example", c.detail); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.kind, c.detail, got, c.want)
		}
	}
}

func TestNewDestination_onlyForQuietDevices(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		now := time.Now()
		r.knows(1, now.Add(-7*day), "a.com", "b.com", "c.com", "d.com") // four on one day
		r.knows(2, now.Add(-8*day), "e.com", "f.com", "g.com", "h.com") // too long ago to matter
		r.start()
		r.record(query(1, "one.com", now), query(2, "two.com", now))
		r.wantSignals(1)
		r.wantSignals(2, "new_destination two.com open 1")
		// Known to another device, though not written yet.
		r.record(query(2, "one.com", now))
		r.wantSignals(2, "new_destination two.com open 1")
	})
}

func TestPausedRewrittenAndSafeSearchAreIgnored(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.start()
		now := time.Now()
		ad, threat, rewritten := query(1, "ads.com", now), query(1, "bad.com", now), query(1, "nas.com", now)
		ad.Passed, threat.Passed, rewritten.Rewritten = event.AdBlocked, event.ThreatBlocked, true
		safe := query(1, "search.com", now)
		safe.SafeSearch = true
		// The last one is queued behind them: once it is through, they would be too.
		r.record(ad, threat, rewritten, safe, query(1, "new.com", now))
		r.wantSignals(1, "new_destination new.com open 1")
		time.Sleep(flushEvery)
		synctest.Wait()
		r.want(1, `SELECT count(*) FROM device_domain`)
		r.want(1, `SELECT count(*) FROM device_domain WHERE domain = 'new.com'`)
	})
}

func TestBeacon_onlyForNewDomains(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		now := time.Now()
		r.knows(1, now.Add(-8*day), "old.com")
		r.knows(1, now.Add(-day), "shared.com")
		r.knows(2, now.Add(-8*day), "shared.com")
		r.start()
		r.record(beacon(1, "old.com", now)...)
		r.record(beacon(1, "shared.com", now)...)
		r.record(burst(1, now)...)
		r.wantSignals(1, "nx_burst  open 1")
		// Also when the other device's profile is in memory.
		r.record(query(2, "shared.com", now))
		r.record(beacon(1, "shared.com", now.Add(130*time.Minute))...)
		r.wantSignals(1, "nx_burst  open 1")
	})
}

func TestBeacon_onTwoDevicesAtOnce(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.opt.Registered = nil
		now := time.Now()
		r.knows(1, now.Add(-day), "c2.com")
		r.knows(2, now.Add(-2*day), "c2.com")
		r.start()
		r.record(beacon(1, "c2.com", now)...)
		r.record(beacon(2, "c2.com", now)...)
		r.wantSignals(1, "beacon c2.com open 1")
		r.wantSignals(2, "beacon c2.com open 1")
	})
}

func TestBeacon_countsEachRunOnce(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.opt.Registered = nil
		now := time.Now()
		r.knows(1, now.Add(-day), "c2.com")
		r.start()
		// 13 calls are a run.
		run := func(i int) []event.Event { return beacon(1, "c2.com", now.Add(time.Duration(i)*130*time.Minute)) }
		r.record(run(0)...)
		r.wantSignals(1, "beacon c2.com open 1")
		r.record(run(1)[:12]...)
		r.wantSignals(1, "beacon c2.com open 1")
		r.record(run(1)[12])
		r.wantSignals(1, "beacon c2.com open 2")
	})
}

func TestBeacon_repeatedInAnIncident(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.answers(0, nil) // muted, say
		now := time.Now()
		r.knows(1, now.Add(-day), "c2.com")
		r.start()
		run := func(i int) []event.Event { return beacon(1, "c2.com", now.Add(time.Duration(i)*130*time.Minute)) }
		r.record(burst(1, now)...)
		r.record(run(0)...)
		r.wantSignals(1, "nx_burst  escalated 1", "beacon c2.com escalated 1")
		r.want(0, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL`)
		// Each run counts on the incident once, not each query, and the incident may let a message out again.
		r.record(run(1)...)
		r.want(2, `SELECT count FROM incident`)
		r.answers(1, nil)
		r.record(run(2)...)
		r.wantSignals(1, "nx_burst  escalated 1", "beacon c2.com escalated 3")
		r.want(now.Add(260*time.Minute).UnixMilli(), `SELECT last_seen FROM signal WHERE kind = 'beacon'`)
		r.want(3, `SELECT count FROM incident WHERE last_seen = ?`, now.Add(260*time.Minute).UnixMilli())
		opened := r.opened.all()
		if len(opened) != 3 || opened[2].title != "Unusual behaviour on device 1" ||
			!strings.HasPrefix(opened[2].body, "Asked for c2") || strings.Contains(opened[2].body, "\n") {
			t.Errorf("incidents = %q", opened)
		}
		r.want(1, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL AND kind = 'beacon'`)
		r.want(1, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL`)

		// The next one is another matter.
		r.exec(`UPDATE incident SET state = 'resolved'`)
		// Resolved between the repeat and its count on the incident: no new one because of what is dealt with.
		r.must(r.e.escalate(t.Context(), signal{id: r.signalID(store.SignalBeacon), deviceID: 1, kind: store.SignalBeacon,
			subject: "c2.com", state: store.SignalEscalated, count: 3, last: now.Add(260 * time.Minute).UnixMilli()}))
		r.want(1, `SELECT count(*) FROM incident`)
		r.record(run(3)...)
		r.wantSignals(1, "nx_burst  escalated 1", "beacon c2.com escalated 3", "beacon c2.com open 1")
	})
}

func TestBeacon_dismissed(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		now := time.Now()
		r.knows(1, now.Add(-day), "c2.com")
		r.start()
		run := func(i int) []event.Event { return beacon(1, "c2.com", now.Add(time.Duration(i)*130*time.Minute)) }
		r.record(run(0)...)
		r.record(run(1)[:6]...) // no part of the next run
		r.must(r.e.Dismiss(t.Context(), r.signalID(store.SignalBeacon)))
		r.record(run(1)[6:]...)
		r.record(run(2)[:5]...)
		r.wantSignals(1, "beacon c2.com dismissed 1")
		r.record(run(2)[5])
		r.wantSignals(1, "beacon c2.com dismissed 1", "beacon c2.com open 1")
	})
}

func TestMemoryIsBounded(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		now := time.Now()
		for i := range 2 * maxBeacons {
			r.record(query(1, fmt.Sprintf("a7k2m9x4q1z8b5n3c6v0d1234.d%d.com", i), now.Add(time.Duration(i)*time.Second)))
		}
		for i := range 2 * maxBeaconTimes {
			r.record(query(1, "one.com", now.Add(time.Duration(i)*5*time.Second)))
		}
		p := r.e.devices[1]
		if len(p.beacons) != maxBeacons || len(p.lookups) != maxLookups || len(p.beacons["one.com"]) != maxBeaconTimes {
			t.Errorf("beacons = %d, lookups = %d, times = %d", len(p.beacons), len(p.lookups), len(p.beacons["one.com"]))
		}
		if p.lookups[fmt.Sprintf("d%d.com", 2*maxBeacons-1)] == nil {
			t.Error("the newest lookup window is gone")
		}
	})
}

func TestBackfill(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.exec(`DELETE FROM setting`)
		r.exec(`UPDATE device SET learned_at = NULL, active_days = 0`)
		now := time.Now()
		log := func(device any, name string, at time.Time, result string, rcode int) {
			r.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms)
				VALUES (?, ?, '', ?, 1, ?, 0, ?, 1)`, at.UnixMilli(), device, name, result, rcode)
		}
		for d := range 7 {
			log(1, "www.a.com", now.AddDate(0, 0, -d), "allowed", 0)
		}
		log(2, "a.com", now.AddDate(0, 0, -1), "allowed", 0)
		log(2, "b.com", now, "allowed", 0)
		log(2, "blocked.com", now.AddDate(0, 0, -3), "ad_blocked", 0)
		log(2, "gone.com", now.AddDate(0, 0, -4), "allowed", 3)
		log(2, "nas.home.example", now.AddDate(0, 0, -5), "allowed", 0)
		log(nil, "nobody.com", now, "allowed", 0)
		r.start()
		r.want(now.UnixMilli(), `SELECT learned_at FROM device WHERE id = 1 AND active_days = 7`)
		r.want(2, `SELECT active_days FROM device WHERE id = 2 AND learned_at IS NULL AND last_active_day = 20000101`)
		r.want(0, `SELECT active_days FROM device WHERE id = 3`)
		r.want(3, `SELECT count(*) FROM device_domain`)
		r.want(7, `SELECT queries FROM device_domain WHERE device_id = 1 AND domain = 'a.com' AND first_seen = ? AND last_seen = ?`,
			now.AddDate(0, 0, -6).UnixMilli(), now.UnixMilli())

		// The day counted already is not counted again.
		r.record(query(2, "b.com", now))
		r.stop()
		r.want(2, `SELECT active_days FROM device WHERE id = 2`)

		log(3, "late.com", now, "allowed", 0)
		r.start()
		r.want(0, `SELECT count(*) FROM device_domain WHERE device_id = 3`)
	})
}

func TestBackfill_learnsHabits(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.exec(`DELETE FROM setting`)
		r.exec(`UPDATE device SET learned_at = NULL, active_days = 0`)
		now := time.Now()
		log := func(events []event.Event) {
			for _, ev := range events {
				r.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms)
					VALUES (?, ?, '', ?, 1, 'allowed', 0, ?, 1)`, ev.Time.UnixMilli(), ev.Client.As4()[3], ev.Name, ev.Rcode)
			}
		}
		for d := range 7 {
			log([]event.Event{query(1, "www.a.com", now.AddDate(0, 0, -d))})
		}
		first, last := now.AddDate(0, 0, -3), now.AddDate(0, 0, -1)
		// In the log out of order: it is read in the order of time.
		log(burst(1, last))
		log(burst(1, first))
		log(lookups(1, "data.com", last))
		log(beacon(1, "c2.com", last))
		log(burst(2, last)[:29]) // one too few
		log([]event.Event{query(2, "a.com", last)})
		r.start()
		r.want(3, `SELECT count(*) FROM normal WHERE device_id = 1 AND source = 'learned'`)
		r.want(1, `SELECT count(*) FROM normal WHERE kind = 'nx_burst' AND created_at = ? AND last_seen = ?`,
			first.UnixMilli(), last.UnixMilli())
		r.want(3, `SELECT count(*) FROM normal`)
		r.want(1, `SELECT count(*) FROM device WHERE learned_at IS NOT NULL`)
		r.want(0, `SELECT count(*) FROM signal`)

		// The device is watched now, and its habits are none of the owner's business.
		r.record(burst(1, now)...)
		r.record(lookups(1, "data.com", now)...)
		r.record(beacon(1, "c2.com", now)...)
		r.wantSignals(1)
		r.want(3, `SELECT count(*) FROM normal WHERE last_seen = ?`, now.UnixMilli())
		if n := len(r.names.all()) + len(r.opened.all()); n != 0 {
			t.Errorf("asked %q, incidents %q", r.names.all(), r.opened.all())
		}
		r.record(lookups(1, "a.com", now)...)
		r.wantSignals(1, "lookup_data a.com open 1")
	})
}

func TestBackfill_skipsNotedQueries(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.exec(`DELETE FROM setting`)
		r.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms, note) VALUES
			(?1, 1, '', 'a.com', 1, 'allowed', 0, 0, 1, ''), (?1, 1, '', 'ads.com', 1, 'allowed', 0, 0, 1, 'paused'),
			(?1, 1, '', 'nas.com', 1, 'allowed', 0, 0, 1, 'rewritten'),
			(?1, 1, '', 'search.com', 1, 'allowed', 0, 0, 1, 'safesearch')`, time.Now().UnixMilli())
		r.start()
		r.want(1, `SELECT count(*) FROM device_domain`)
		r.want(1, `SELECT count(*) FROM device_domain WHERE domain = 'a.com'`)
	})
}

func TestBackfill_chunks(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.exec(`DELETE FROM setting`)
		r.exec(`WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
			INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms)
			SELECT ?, 1, '', 'd' || (i % ?) || '.com', 1, 'allowed', 0, 0, 1 FROM n`,
			backfillRead+10, time.Now().UnixMilli(), backfillWrite+5)
		r.start()
		r.want(backfillWrite+5, `SELECT count(*) FROM device_domain`)
		r.want(backfillRead+10, `SELECT sum(queries) FROM device_domain`)
	})
}

func TestYoungDestination(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		now := time.Now()
		r.registered["young.com"] = now.Add(-10 * day)
		r.registered["old.com"] = now.Add(-900 * day)
		r.start()
		r.record(query(1, "young.com", now))
		r.wantSignals(1, "new_destination young.com escalated 1", "young_destination young.com escalated 1")
		if len(r.opened.all()) != 1 || r.opened.all()[0].title != "Unusual behaviour on device 1" ||
			!strings.Contains(r.opened.all()[0].body, "registered only on 1999-12-22") || strings.Count(r.opened.all()[0].body, "\n") != 1 {
			t.Errorf("incidents = %q", r.opened.all())
		}
		r.want(2, `SELECT count(*) FROM signal WHERE incident_id IS NOT NULL AND closed_at IS NOT NULL`)

		// Asked for one after the other, never faster than askEvery.
		r.record(query(2, "old.com", now), query(2, "unknown.com", now))
		if !slices.Equal(r.names.all(), []string{"young.com"}) {
			t.Errorf("asked at once: %q", r.names.all())
		}
		time.Sleep(askEvery)
		synctest.Wait()
		if !slices.Equal(r.names.all(), []string{"young.com", "old.com"}) {
			t.Errorf("asked after a pause: %q", r.names.all())
		}
		time.Sleep(askEvery)
		synctest.Wait()
		r.wantSignals(2, "new_destination old.com open 1", "new_destination unknown.com open 1")

		// Another signal about the same domains asks nothing within the day; an unknown one is asked again later.
		again := func(at time.Time) {
			r.exec(`DELETE FROM signal WHERE device_id = 2`)
			r.record(lookups(2, "old.com", at)...)
			r.record(lookups(2, "unknown.com", at)...)
			time.Sleep(3 * askEvery)
			synctest.Wait()
		}
		again(now)
		if len(r.names.all()) != 3 {
			t.Errorf("asked = %q", r.names.all())
		}
		r.stop()
		time.Sleep(day)
		r.start()
		again(time.Now())
		if want := []string{"young.com", "old.com", "unknown.com", "unknown.com"}; !slices.Equal(r.names.all(), want) {
			t.Errorf("asked = %q, want %q", r.names.all(), want)
		}
	})
}

func TestYoungDestination_escalatesAtEveryLevel(t *testing.T) {
	for _, level := range []Level{Low, Normal, High} {
		t.Run(string(level), func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				now := time.Now()
				r.registered["young.com"] = now.Add(-10 * day)
				r.start()
				r.must(r.e.SetSettings(t.Context(), Settings{level, 8, true, false}))
				r.record(query(1, "young.com", now))
				r.wantSignals(1, "new_destination young.com escalated 1", "young_destination young.com escalated 1")
				if len(r.opened.all()) != 1 {
					t.Errorf("incidents = %q", r.opened.all())
				}
			})
		})
	}
}

func TestYoungDestination_asksAgainAfterAFailure(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		var up atomic.Bool
		r.opt.Registered = func(_ context.Context, domain string) (time.Time, bool, error) {
			r.names.add(domain)
			if !up.Load() {
				return time.Time{}, false, errors.New("no answer")
			}
			return time.Now().Add(-day), true, nil
		}
		r.start()
		r.record(query(1, "young.com", time.Now()))
		time.Sleep(10*time.Minute - time.Second)
		synctest.Wait()
		if len(r.names.all()) != 1 {
			t.Errorf("asked too early: %q", r.names.all())
		}
		r.wantSignals(1, "new_destination young.com open 1")
		up.Store(true)
		time.Sleep(time.Second)
		synctest.Wait()
		r.wantSignals(1, "new_destination young.com escalated 1", "young_destination young.com escalated 1")
		if len(r.opened.all()) != 1 {
			t.Errorf("incidents = %q", r.opened.all())
		}
		r.want(0, `SELECT failures FROM domain_age WHERE error = ''`)
		time.Sleep(2 * requeueEvery)
		synctest.Wait()
		if len(r.names.all()) != 2 {
			t.Errorf("asked = %q", r.names.all())
		}
	})
}

func TestYoungDestination_asksLessOftenWhileItFails(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		var known atomic.Bool
		var asked notes[time.Duration]
		start := time.Now()
		r.opt.Registered = func(context.Context, string) (time.Time, bool, error) {
			asked.add(time.Since(start))
			if known.Load() {
				return time.Time{}, false, nil // the registry does not know it
			}
			return time.Time{}, false, errors.New("no answer")
		}
		r.start()
		r.record(query(1, "a.com", time.Now()))
		time.Sleep(56 * time.Hour)
		synctest.Wait()
		r.want(6, `SELECT failures FROM domain_age`)
		known.Store(true)
		time.Sleep(24 * time.Hour) // 79 h 10 min: an answer
		synctest.Wait()
		r.want(0, `SELECT failures FROM domain_age`)
		time.Sleep(20 * time.Hour)
		known.Store(false)
		time.Sleep(4 * time.Hour) // a day after it, and it counts from the start again
		synctest.Wait()
		r.want(2, `SELECT failures FROM domain_age`)
		var minutes []int
		for _, d := range asked.all() {
			minutes = append(minutes, int(d.Minutes()))
		}
		if want := []int{0, 10, 70, 430, 1870, 3310, 4750, 6190, 6200}; !slices.Equal(minutes, want) {
			t.Errorf("asked after minutes %v, want %v", minutes, want)
		}
	})
}

func TestYoungDestination_asksAfterARestart(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		now := time.Now()
		r.registered["young.com"] = now.Add(-10 * day)
		// Two devices on one domain, and what is never asked for.
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen) VALUES
			(1, 'beacon', 'young.com', 'open', ?1, ?1), (1, 'lookup_data', 'young.com', 'open', ?1, ?1),
			(2, 'lookup_data', 'young.com', 'open', ?1, ?1), (2, 'nx_burst', '', 'open', ?1, ?1),
			(2, 'beacon', 'closed.com', 'dismissed', ?1, ?1), (2, 'beacon', 'known.com', 'open', ?1, ?1)`, now.UnixMilli())
		r.exec(`UPDATE signal SET counted_at = first_seen`)
		r.exec(`INSERT INTO domain_age (domain, registered_at, checked_at) VALUES ('known.com', 1, ?)`,
			now.Add(-89*day).UnixMilli())
		r.exec(`INSERT INTO setting (key, value) VALUES (?, 'false')`, keyRDAP)
		r.start()
		time.Sleep(2 * requeueEvery)
		synctest.Wait()
		if len(r.names.all()) != 0 {
			t.Errorf("asked although switched off: %q", r.names.all())
		}
		r.stop()
		r.exec(`UPDATE setting SET value = 'true' WHERE key = ?`, keyRDAP)
		r.start()
		if !slices.Equal(r.names.all(), []string{"young.com"}) {
			t.Errorf("asked = %q", r.names.all())
		}
		r.want(2, `SELECT count(*) FROM signal WHERE kind = 'young_destination' AND state = 'escalated' AND count = 1`)
	})
}

func TestYoungDestination_aKnownDateExpires(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		now := time.Now()
		// Both lapsed and were registered anew since.
		r.registered["a.com"], r.registered["b.com"] = now.Add(-2*day), now.Add(-2*day)
		r.exec(`INSERT INTO domain_age (domain, registered_at, checked_at) VALUES ('a.com', 1, ?), ('b.com', 1, ?)`,
			now.Add(-90*day).UnixMilli(), now.Add(-90*day+time.Hour).UnixMilli())
		// Kept by its open signal: the start prunes, and asks for a.com on its own.
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen) VALUES
			(1, 'beacon', 'a.com', 'open', ?1, ?1), (2, 'beacon', 'b.com', 'open', ?1, ?1)`, now.UnixMilli())
		r.start()
		if !slices.Equal(r.names.all(), []string{"a.com"}) {
			t.Errorf("asked = %q", r.names.all())
		}
		r.wantSignals(1, "beacon a.com escalated 1", "young_destination a.com escalated 1")
		r.wantSignals(2, "beacon b.com open 1")
		time.Sleep(time.Hour + requeueEvery)
		synctest.Wait()
		if !slices.Equal(r.names.all(), []string{"a.com", "b.com"}) {
			t.Errorf("asked = %q", r.names.all())
		}
		r.wantSignals(2, "beacon b.com escalated 1", "young_destination b.com escalated 1")
	})
}

func TestYoungDestination_joinsAnOpenIncident(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		now := time.Now()
		r.registered["young.com"] = now.Add(-10 * day)
		r.registered["old.com"] = now.Add(-900 * day)
		r.exec(`INSERT INTO incident (id, device_id, indicator, kind, class, state, count, first_seen, last_seen)
			VALUES (5, 1, 'behaviour', 'behaviour', 'threat', 'open', 1, 1, 1)`)
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen) VALUES
			(1, 'beacon', 'young.com', 'open', ?1, ?1), (1, 'lookup_data', 'old.com', 'open', ?1, ?1)`,
			now.Add(-3*day).UnixMilli())
		r.exec(`UPDATE signal SET counted_at = first_seen`)
		r.start()
		time.Sleep(askEvery)
		synctest.Wait()
		// The one it was looked up for comes along, the other is too old.
		r.wantSignals(1, "beacon young.com escalated 1", "lookup_data old.com open 1", "young_destination young.com escalated 1")
		r.want(2, `SELECT count(*) FROM signal WHERE incident_id = 5`)
		r.want(2, `SELECT count FROM incident`)
	})
}

func TestYoungDestination_asksWhenTheDailyLimitIsOver(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.exec(`INSERT INTO setting (key, value) VALUES (?, ?)`, keyAgeAsks, fmt.Sprintf("20000101 %d", asksPerDay))
		r.start()
		r.record(query(1, "a.com", time.Now()))
		time.Sleep(12*time.Hour - time.Second)
		synctest.Wait()
		if len(r.names.all()) != 0 {
			t.Errorf("asked beyond the limit: %q", r.names.all())
		}
		time.Sleep(requeueEvery + time.Second)
		synctest.Wait()
		if !slices.Equal(r.names.all(), []string{"a.com"}) {
			t.Errorf("asked = %q", r.names.all())
		}
	})
}

func TestYoungDestination_queuesADomainOnce(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		asked, answer := make(chan struct{}), make(chan struct{})
		r.opt.Registered = func(_ context.Context, domain string) (time.Time, bool, error) {
			r.names.add(domain)
			asked <- struct{}{}
			<-answer
			return time.Time{}, false, nil
		}
		r.start()
		r.e.Record(query(1, "a.com", time.Now()))
		waittest.Done(t, "registry asked", asked)
		r.record(query(1, "b.com", time.Now()))
		r.record(lookups(2, "b.com", time.Now())...)
		r.must(r.e.queueUnknownAges(t.Context()))
		r.must(r.e.queueUnknownAges(t.Context()))
		if n := len(r.e.candidates); n != 2 { // b.com, and a.com whose answer is not there yet
			t.Errorf("%d domains wait, want 2", n)
		}
		close(answer)
		waittest.Done(t, "registry asked for b.com", asked)
		time.Sleep(3 * askEvery)
		synctest.Wait()
		if !slices.Equal(r.names.all(), []string{"a.com", "b.com"}) {
			t.Errorf("asked = %q", r.names.all())
		}
	})
}

func TestYoungDestination_switchedOff(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		s := defaultSettings()
		s.RDAP = false
		r.must(r.e.SetSettings(t.Context(), s))
		r.record(query(1, "off.com", time.Now()))
		time.Sleep(2 * askEvery)
		r.wantSignals(1, "new_destination off.com open 1")
		s.RDAP = true
		r.must(r.e.SetSettings(t.Context(), s))
		r.record(query(1, "on.com", time.Now()))
		if !slices.Equal(r.names.all(), []string{"on.com"}) {
			t.Errorf("asked = %q", r.names.all())
		}
	})
}

func TestYoungDestination_closedMeanwhile(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		asked, answer := make(chan struct{}), make(chan struct{})
		r.opt.Registered = func(context.Context, string) (time.Time, bool, error) {
			asked <- struct{}{}
			<-answer
			return time.Now().Add(-day), true, nil
		}
		r.start()
		r.e.Record(query(1, "young.com", time.Now()))
		waittest.Done(t, "registry asked", asked)
		r.must(r.e.Dismiss(t.Context(), r.signalID(store.SignalNewDestination)))
		answer <- struct{}{}
		synctest.Wait()
		r.want(1, `SELECT count(*) FROM domain_age WHERE registered_at IS NOT NULL`)
		r.wantSignals(1, "new_destination young.com dismissed 1")
	})
}

func TestYoungDestination_limits(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = func(_ context.Context, domain string) (time.Time, bool, error) {
			r.names.add(domain)
			return time.Time{}, false, errors.New("no\nanswer")
		}
		r.exec(`INSERT INTO setting (key, value) VALUES (?, ?)`, keyAgeAsks, fmt.Sprintf("20000101 %d", asksPerDay-3))
		r.start()
		r.record(query(1, "a.com", time.Now()), query(1, "b.com", time.Now()))
		// Twice about one domain are two questions.
		time.Sleep(6 * time.Hour)
		synctest.Wait()
		if want := []string{"a.com", "b.com", "a.com"}; !slices.Equal(r.names.all(), want) {
			t.Errorf("asked = %q, want %q", r.names.all(), want)
		}
		r.want(1, `SELECT count(*) FROM domain_age WHERE domain = 'a.com' AND registered_at IS NULL AND error = 'no answer'`)
	})
}

// Each was asked for once today, however often before.
func TestYoungDestination_limitWithOldFailures(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.exec(`WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50)
			INSERT INTO domain_age (domain, checked_at, failures) SELECT 'd' || i, ?, 10 FROM n`, time.Now().UnixMilli())
		r.exec(`INSERT INTO setting (key, value) VALUES (?, '20000101 50')`, keyAgeAsks)
		r.start()
		r.record(query(1, "a.com", time.Now()))
		if !slices.Equal(r.names.all(), []string{"a.com"}) {
			t.Errorf("asked = %q", r.names.all())
		}
		r.want(1, `SELECT count(*) FROM setting WHERE key = ? AND value = '20000101 51'`, keyAgeAsks)
	})
}

func TestEscalation(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.exec(`UPDATE device SET name = '@everyone <b>' WHERE id = 1`)
		r.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.0.2.2', 2, 1)`)
		r.exec(`UPDATE device SET name = '' WHERE id = 2`)

		// Two of a kind are not enough, nor a second kind a day later.
		r.record(query(1, "a.com", now), query(1, "b.com", now))
		r.record(burst(1, now.Add(25*time.Hour))...)
		if len(r.opened.all()) != 0 {
			t.Fatalf("incidents = %q", r.opened.all())
		}
		r.record(lookups(1, "a.com", now.Add(26*time.Hour))...)
		r.wantSignals(1, "new_destination a.com open 1", "new_destination b.com open 1", "nx_burst  escalated 1", "lookup_data a.com escalated 1")
		if len(r.opened.all()) != 1 || strings.ContainsAny(r.opened.all()[0].title+r.opened.all()[0].body, "@<") ||
			strings.Contains(r.opened.all()[0].body, "Asked for a") {
			t.Errorf("incidents = %q", r.opened.all())
		}
		// While the incident is open, one signal is enough.
		r.record(query(1, "c.com", now.Add(3*day)))
		r.want(3, `SELECT count(*) FROM signal WHERE state = 'escalated' AND incident_id = (SELECT id FROM incident)`)
		r.want(2, `SELECT count FROM incident`)

		// A failed incident leaves the signals open; the next one takes them along.
		r.answers(1, errors.New("no"))
		r.record(query(2, "x.com", now))
		r.record(burst(2, now)...)
		r.wantSignals(2, "new_destination x.com open 1", "nx_burst  open 1")
		r.answers(1, nil)
		r.record(query(2, "y.com", now))
		r.wantSignals(2, "new_destination x.com escalated 1", "nx_burst  escalated 1", "new_destination y.com escalated 1")
		if last := r.opened.all()[len(r.opened.all())-1]; last.title != "Unusual behaviour on 192.0.2.2" {
			t.Errorf("title = %q", last.title)
		}
	})
}

func TestEscalation_ofARepeatedSignal(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		now := time.Now()
		at := func(hours int) time.Time { return now.Add(time.Duration(hours) * time.Hour) }
		r.start()
		// Still going on when the second kind comes, though it began long before.
		for i := range 3 {
			r.record(burst(1, at(20*i))...)
		}
		r.wantSignals(1, "nx_burst  open 3")
		r.record(query(1, "a.com", at(41)))
		r.wantSignals(1, "nx_burst  escalated 3", "new_destination a.com escalated 1")
		r.want(at(41).UnixMilli(), `SELECT last_seen FROM incident`)

		// Too far apart, until the first one comes again.
		r.record(burst(2, now)...)
		r.record(query(2, "b.com", at(30)))
		r.wantSignals(2, "nx_burst  open 1", "new_destination b.com open 1")
		if len(r.opened.all()) != 1 {
			t.Errorf("incidents = %q", r.opened.all())
		}
		r.record(burst(2, at(31))...)
		r.wantSignals(2, "nx_burst  escalated 2", "new_destination b.com escalated 1")
	})
}

func TestEscalation_afterAFailedMark(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		now := time.Now()
		r.start()
		r.exec(`CREATE TRIGGER broken BEFORE UPDATE ON signal WHEN NEW.state = 'escalated' BEGIN SELECT RAISE(ABORT, 'no'); END`)
		r.record(query(1, "a.com", now))
		r.record(burst(1, now)...)
		// Neither message nor mark.
		if len(r.opened.all()) != 1 || r.woken.Load() != 0 {
			t.Errorf("incidents = %q, woken %d times", r.opened.all(), r.woken.Load())
		}
		r.want(0, `SELECT count(*) FROM incident`)
		r.want(0, `SELECT count(*) FROM told`)
		r.wantSignals(1, "new_destination a.com open 1", "nx_burst  open 1")
		r.exec(`DROP TRIGGER broken`)
		r.record(query(1, "b.com", now))
		r.wantSignals(1, "new_destination a.com escalated 1", "nx_burst  escalated 1", "new_destination b.com escalated 1")
		r.want(3, `SELECT count(*) FROM signal WHERE incident_id = (SELECT id FROM incident)`)
		r.want(1, `SELECT count(*) FROM told WHERE body LIKE '%for a%for b%'`)
		if r.woken.Load() != 1 {
			t.Errorf("woken %d times", r.woken.Load())
		}
	})
}

// toHour sleeps to a time of the day and lets the engine do what is due.
func toHour(hour int) {
	now := time.Now().UTC()
	next := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, time.UTC)
	if !next.After(now) {
		next = next.AddDate(0, 0, 1)
	}
	time.Sleep(next.Sub(now))
	synctest.Wait()
}

func TestDigest(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start() // after the hour: nothing to tell, and today is done
		r.want(20000101, `SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?`, keyDigestDay)
		if len(r.sent.all()) != 0 {
			t.Fatalf("digests without signals = %q", r.sent.all())
		}
		now := time.Now()
		r.record(query(1, "a.com", now), query(2, "muted.com", now))
		r.record(query(2, "x.com", now))
		r.record(burst(2, now)...) // an incident: tells of itself
		r.exec(`INSERT INTO device (id, name, first_seen, last_seen, learned_at, muted_until) VALUES (4, 'quiet', 1, 1, 1, ?)`,
			now.Add(5*day).UnixMilli())
		r.record(query(4, "hush.com", now))

		// Nobody listens: it stays for the next day.
		r.answers(0, nil)
		toHour(8)
		if len(r.sent.all()) != 1 || r.sent.all()[0].title != "1 unusual thing on your network" ||
			!strings.HasPrefix(r.sent.all()[0].body, "device 1: Asked for a") || strings.Contains(r.sent.all()[0].body, "\n") {
			t.Fatalf("digests = %q", r.sent.all())
		}
		r.want(1, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL AND device_id = 4`)
		r.want(1, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL AND device_id <> 2`)
		r.want(3, `SELECT count(*) FROM signal WHERE digested_at = ? AND device_id = 2`, now.UnixMilli())

		// An error does not stop the timer.
		r.answers(1, errors.New("no"))
		toHour(8)
		if len(r.sent.all()) != 2 {
			t.Fatalf("digests = %q", r.sent.all())
		}
		r.answers(1, nil)
		time.Sleep(digestRetry)
		synctest.Wait()
		if len(r.sent.all()) != 3 {
			t.Fatalf("digests = %q", r.sent.all())
		}
		// Told once, neither a restart nor another day repeats it.
		r.stop()
		r.start()
		toHour(8)
		r.record(query(1, "b.com", time.Now()))
		toHour(8)
		if len(r.sent.all()) != 4 || strings.Contains(r.sent.all()[3].body, "\n") {
			t.Errorf("digests = %q", r.sent.all())
		}
	})
}

func TestDigest_tellsOfSilentIncidents(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.exec(`INSERT INTO device (id, name, first_seen, last_seen, learned_at) VALUES (4, 'done', 1, 1, 1)`)
		r.exec(`UPDATE device SET muted_until = ? WHERE id = 2`, now.Add(5*day).UnixMilli())
		r.answers(0, nil)
		for id := range byte(4) {
			if id != 2 {
				r.record(query(id+1, fmt.Sprintf("d%d.com", id+1), now))
				r.record(burst(id+1, now)...)
			}
		}
		r.want(3, `SELECT count(*) FROM incident`)
		r.want(6, `SELECT count(*) FROM signal WHERE state = 'escalated' AND digested_at IS NULL`)
		r.exec(`UPDATE incident SET state = 'resolved' WHERE device_id = 4`)

		r.answers(1, nil)
		toHour(8)
		sent := r.sent.all()
		if len(sent) != 1 || sent[0].title != "2 unusual things on your network" ||
			strings.Count(sent[0].body, "device 1: ") != 2 || strings.Count(sent[0].body, "\n") != 1 {
			t.Fatalf("digests = %q", sent)
		}
		// Those of the muted device in silence; what the owner resolved needs none.
		r.want(2, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL AND device_id = 1`)
		r.want(2, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL AND device_id = 2`)
		r.want(0, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL AND device_id = 4`)

		// This one the incident's own message tells of.
		r.record(query(1, "more.com", time.Now()))
		r.want(time.Now().UnixMilli(), `SELECT digested_at FROM signal WHERE subject = 'more.com' AND state = 'escalated'`)
		toHour(8)
		r.want(int64(r.e.date(time.Now(), 0)), `SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?`, keyDigestDay)
		if len(r.sent.all()) != 1 {
			t.Errorf("digests = %q", r.sent.all())
		}
	})
}

// What the digest told of still adds up to an incident, whose message does not repeat it.
func TestDigest_thenAnIncident(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(query(1, "a.com", now))
		r.record(query(2, "b.com", now), query(2, "c.com", now))
		toHour(8)
		digested := time.Now().UnixMilli()
		if sent := r.sent.all(); len(sent) != 1 || strings.Count(sent[0].body, "Asked for ") != 3 {
			t.Fatalf("digests = %q", sent)
		}

		later := time.Now().Add(time.Hour)
		r.record(burst(1, later)...)
		r.record(burst(2, later)...)
		r.wantSignals(1, "new_destination a.com escalated 1", "nx_burst  escalated 1")
		r.want(2, `SELECT count(*) FROM signal WHERE incident_id = (SELECT id FROM incident WHERE device_id = 1)`)
		r.want(3, `SELECT count(*) FROM signal WHERE incident_id = (SELECT id FROM incident WHERE device_id = 2)`)
		r.want(3, `SELECT count(*) FROM signal WHERE kind = 'new_destination' AND digested_at = ?`, digested)
		r.want(2, `SELECT count(*) FROM signal WHERE kind = 'nx_burst' AND digested_at IS NOT NULL`)
		opened := r.opened.all()
		if len(opened) != 2 {
			t.Fatalf("incidents = %q", opened)
		}
		for i, more := range []string{"and 1 more from an earlier daily summary", "and 2 more from an earlier daily summary"} {
			lines := strings.Split(opened[i].body, "\n")
			if len(lines) != 2 || !strings.HasPrefix(lines[0], "Asked for 30 names") || lines[1] != more {
				t.Errorf("incident %d = %q", i, opened[i])
			}
		}

		// One that only comes again: the incident may let a message out, which has nothing to list.
		r.record(burst(1, later.Add(25*time.Hour))...)
		r.wantSignals(1, "new_destination a.com escalated 1", "nx_burst  escalated 2")
		opened = r.opened.all()
		if len(opened) != 3 || opened[2].body != "What an earlier message told of goes on." {
			t.Errorf("incidents = %q", opened)
		}
	})
}

func TestDigest_failedMark(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		r.record(query(1, "a.com", time.Now()))
		r.exec(`CREATE TRIGGER broken BEFORE UPDATE ON setting BEGIN SELECT RAISE(ABORT, 'no'); END`)
		toHour(8)
		if len(r.sent.all()) != 1 || r.woken.Load() != 0 {
			t.Fatalf("digests = %q, woken %d times", r.sent.all(), r.woken.Load())
		}
		// Neither message nor mark.
		r.want(0, `SELECT count(*) FROM told`)
		r.want(0, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL`)

		r.record(query(1, "b.com", time.Now()))
		r.exec(`DROP TRIGGER broken`)
		time.Sleep(digestRetry)
		synctest.Wait()
		r.stop()
		r.start()
		toHour(8)
		r.want(1, `SELECT count(*) FROM told`)
		r.want(1, `SELECT count(*) FROM told WHERE title LIKE '2 unusual%' AND body LIKE '%for a%for b%'`)
		r.want(2, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL`)
		if r.woken.Load() != 1 {
			t.Errorf("woken %d times", r.woken.Load())
		}
	})
}

func TestDigest_missedWhileOff(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		r.record(query(1, "a.com", time.Now()))
		r.stop()
		time.Sleep(day)
		r.start()
		if len(r.sent.all()) != 1 {
			t.Errorf("digests = %q", r.sent.all())
		}
	})
}

func TestDigest_followsTheHour(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		r.record(query(1, "a.com", time.Now()))
		r.must(r.e.SetSettings(t.Context(), Settings{Sensitivity: Normal, DigestHour: 6}))
		toHour(5)
		if len(r.sent.all()) != 0 {
			t.Fatalf("too early: %q", r.sent.all())
		}
		toHour(6)
		if len(r.sent.all()) != 1 {
			t.Errorf("digests = %q", r.sent.all())
		}
	})
}

func TestDigestMessage(t *testing.T) {
	now := time.Now()
	signals := make([]digestSignal, 13)
	for i := range signals {
		signals[i] = digestSignal{device: fmt.Sprintf("d%d", i), signal: signal{kind: store.SignalNewDestination, subject: "x.com"}}
	}
	signals[11].youngKnown = true
	signals[12].registered = now.Add(-day)
	signals[3].registered = now.Add(-400 * day)
	title, text := digestMessage(signals, now, For(Normal))
	lines := strings.Split(text, "\n")
	if title != "13 unusual things on your network" || len(lines) != 11 || lines[10] != "and 3 more" ||
		!strings.HasPrefix(lines[0], "d11: ") || !strings.HasPrefix(lines[1], "d12: ") || !strings.HasPrefix(lines[2], "d0: ") {
		t.Errorf("%s\n%s", title, text)
	}
}

func TestActions(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(burst(1, now)...)
		id := r.signalID(store.SignalNXBurst)
		r.must(r.e.Dismiss(t.Context(), id))
		if err := r.e.Dismiss(t.Context(), id); !errors.Is(err, ErrNotFound) {
			t.Errorf("dismiss twice: %v", err)
		}
		// Dismissed is not normal. A repeat counts on the open one.
		r.record(burst(1, now.Add(time.Minute))...)
		r.record(burst(1, now.Add(2*time.Minute))...)
		r.wantSignals(1, "nx_burst  dismissed 1", "nx_burst  open 2")

		r.exec(`INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen) VALUES (1, 'nx_burst', '', 'learned', 1, 1)`)
		r.must(r.e.MarkNormal(t.Context(), r.signalID(store.SignalNXBurst)))
		r.want(now.UnixMilli(), `SELECT created_at FROM normal WHERE source = 'owner'`)
		r.record(burst(1, now.Add(3*time.Minute))...)
		r.record(burst(2, now)...) // normal there means nothing here
		r.wantSignals(1, "nx_burst  dismissed 1", "nx_burst  normal 2")
		r.wantSignals(2, "nx_burst  open 1")

		var normal int64
		r.must(r.db.QueryRowContext(t.Context(), `SELECT id FROM normal`).Scan(&normal))
		r.must(r.e.Unlearn(t.Context(), normal))
		r.record(burst(1, now.Add(4*time.Minute))...)
		r.wantSignals(1, "nx_burst  dismissed 1", "nx_burst  normal 2", "nx_burst  open 1")

		r.exec(`INSERT INTO normal (id, device_id, kind, source, created_at, last_seen) VALUES (9, 1, 'beacon', 'learned', 1, 1)`)
		for _, err := range []error{r.e.Unlearn(t.Context(), 9), r.e.Unlearn(t.Context(), 99), r.e.MarkNormal(t.Context(), 99)} {
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("err = %v", err)
			}
		}
	})
}

func TestMarkNormal_ofAnEscalatedSignal(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(query(1, "a.com", now))
		r.record(burst(1, now)...)
		r.wantSignals(1, "new_destination a.com escalated 1", "nx_burst  escalated 1")
		r.must(r.e.MarkNormal(t.Context(), r.signalID(store.SignalNXBurst)))
		r.record(burst(1, now.Add(time.Minute))...)
		r.want(now.Add(time.Minute).UnixMilli(), `SELECT last_seen FROM normal WHERE kind = 'nx_burst'`)
		r.wantSignals(1, "new_destination a.com escalated 1", "nx_burst  normal 1")
		r.want(2, `SELECT count(*) FROM signal WHERE incident_id IS NOT NULL`) // the incident still shows it
	})
}

// refusal is a query of a frozen device for a name outside its domains.
func refusal(device byte, name, domain string, at time.Time) event.Event {
	ev := query(device, name, at)
	ev.Result, ev.Frozen, ev.Rule = event.AdBlocked, true, domain
	return ev
}

func TestFrozen_raisesAndLearnsNothing(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		now := time.Now()
		blocked := query(1, "ads.com", now)
		blocked.Result, blocked.Rule = event.AdBlocked, "ads.com"
		r.record(blocked, refusal(1, "cdn.new.com", "new.com", now), refusal(1, "new.com", "new.com", now.Add(time.Second)))
		r.wantSignals(1, "frozen new.com open 1")
		if got := r.names.all(); !slices.Equal(got, []string{"new.com"}) {
			t.Errorf("age asked of %q", got)
		}
		// Not even while it learns: a refusal must not become normal.
		r.record(refusal(3, "new.com", "new.com", now))
		r.wantSignals(3, "frozen new.com open 1")
		time.Sleep(flushEvery)
		synctest.Wait()
		r.want(0, `SELECT count(*) FROM device_domain`)
		r.want(0, `SELECT count(*) FROM normal`)
		r.want(0, `SELECT active_days FROM device WHERE id = 3`)

		want := "Asked for new.com, outside its frozen profile, and was refused."
		if got := Reason(store.SignalFrozen, "new.com", "{}"); got != want {
			t.Errorf("reason = %q, want %q", got, want)
		}
	})
}

func TestFrozen_escalates(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(refusal(1, "new.com", "new.com", now))
		r.record(burst(1, now)...)
		r.wantSignals(1, "frozen new.com escalated 1", "nx_burst  escalated 1")
	})
}

// A device keeps retrying: once an hour is enough, for each device, kind and subject.
func TestRepeats_hourly(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		for _, after := range []time.Duration{0, time.Second, 0, time.Hour - time.Second} {
			r.record(refusal(1, "a.new.com", "new.com", now.Add(after)), elsewhere(1, "dns.google", true, now.Add(after)))
		}
		r.wantSignals(1, "frozen new.com open 1", "bypass google open 1")
		// Another subject or device is no repeat.
		r.record(refusal(1, "other.com", "other.com", now), refusal(2, "new.com", "new.com", now),
			elsewhere(1, "dns.quad9.net", true, now))
		r.wantSignals(1, "frozen new.com open 1", "bypass google open 1", "frozen other.com open 1", "bypass quad9 open 1")
		r.wantSignals(2, "frozen new.com open 1")
		// The last one that went through counts, not the last query.
		r.record(refusal(1, "new.com", "new.com", now.Add(time.Hour)), elsewhere(1, "dns.google", true, now.Add(time.Hour)))
		r.wantSignals(1, "frozen new.com open 2", "bypass google open 2", "frozen other.com open 1", "bypass quad9 open 1")
	})
}

func TestRepeats_inAnIncident(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(refusal(1, "new.com", "new.com", now))
		r.record(burst(1, now)...)
		r.want(1, `SELECT count FROM incident`)
		for i := range 50 {
			r.record(refusal(1, "new.com", "new.com", now.Add(time.Duration(i)*time.Second)))
		}
		r.want(1, `SELECT count FROM incident`)
		if got := r.opened.all(); len(got) != 1 {
			t.Errorf("told the incidents %d times", len(got))
		}
		r.record(refusal(1, "new.com", "new.com", now.Add(time.Hour)))
		r.want(2, `SELECT count FROM incident`)
	})
}

// A repeat asks the database nothing: it does not even see that it is broken. The first one that failed is no last one.
func TestRepeats_withoutTheDatabase(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(refusal(1, "new.com", "new.com", now), elsewhere(1, "dns.google", true, now))
		r.exec(`CREATE TRIGGER broken BEFORE UPDATE ON signal BEGIN SELECT RAISE(ABORT, 'broken'); END`)
		r.exec(`CREATE TRIGGER full BEFORE INSERT ON signal BEGIN SELECT RAISE(ABORT, 'full'); END`)
		r.record(refusal(1, "new.com", "new.com", now), elsewhere(1, "dns.google", true, now)) // wants no event dropped
		r.e.Record(refusal(1, "other.com", "other.com", now))
		synctest.Wait()
		if n, _ := r.e.Dropped(); n != 1 {
			t.Errorf("%d events dropped", n)
		}
		r.exec(`DROP TRIGGER full`)
		r.e.Record(refusal(1, "other.com", "other.com", now))
		synctest.Wait()
		r.wantSignals(1, "frozen new.com open 1", "bypass google open 1", "frozen other.com open 1")
	})
}

func TestRepeats_memoryIsFreed(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		r.record(refusal(1, "new.com", "new.com", time.Now()))
		time.Sleep(30 * time.Minute)
		r.record(refusal(1, "other.com", "other.com", time.Now()))
		held := func(want int) {
			t.Helper()
			r.e.mu.Lock()
			defer r.e.mu.Unlock()
			if got := len(r.e.devices[1].repeats); got != want {
				t.Errorf("%d repeats held, want %d", got, want)
			}
		}
		held(2)
		r.e.sweep(time.Now().Add(30 * time.Minute))
		held(1)
	})
}

// The owner said "keep refusing": it stays quiet for a week, for this device and domain.
func TestFrozen_dismissed(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		ask := func(device byte, domain string) { r.record(refusal(device, domain, domain, time.Now())) }
		ask(1, "new.com")
		r.must(r.e.Dismiss(r.t.Context(), r.signalID(store.SignalFrozen)))
		ask(1, "new.com")
		time.Sleep(7*day - time.Second)
		ask(1, "new.com")
		r.wantSignals(1, "frozen new.com dismissed 1")
		ask(1, "other.com")
		ask(2, "new.com")
		r.wantSignals(1, "frozen new.com dismissed 1", "frozen other.com open 1")
		r.wantSignals(2, "frozen new.com open 1")
		time.Sleep(time.Hour)
		ask(1, "new.com")
		r.wantSignals(1, "frozen new.com dismissed 1", "frozen other.com open 1", "frozen new.com open 1")
	})
}

// What a pause let through is neither refused nor a habit.
func TestFrozen_passed(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		passed := refusal(1, "new.com", "new.com", time.Now())
		passed.Result, passed.Passed = event.Allowed, event.AdBlocked
		r.record(passed)
		r.wantSignals(1)
		r.must(r.e.Flush(t.Context()))
		r.want(0, `SELECT count(*) FROM device_domain`)
	})
}

// elsewhere is a query for the name of another encrypted resolver, answered or refused by "DNS stays here".
func elsewhere(device byte, name string, refused bool, at time.Time) event.Event {
	ev := query(device, name, at)
	ev.OwnDNS = true
	if refused {
		ev.Result, ev.Rcode, ev.Rule = event.AdBlocked, dns.RcodeNameError, name
	}
	return ev
}

func TestBypass(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		now := time.Now()
		// Also while it learns, once for each provider.
		r.record(elsewhere(3, "cloudflare-dns.com", false, now), elsewhere(3, "one.one.one.one", false, now),
			elsewhere(3, "dns.google", false, now))
		r.wantSignals(3, "bypass cloudflare open 1", "bypass google open 1")
		r.want(0, `SELECT count(*) FROM normal`)
		r.record(elsewhere(1, "dns.quad9.net", true, now))
		r.wantSignals(1, "bypass quad9 open 1")

		// What was answered is learned, what was refused is not.
		r.must(r.e.Flush(t.Context()))
		r.want(3, `SELECT count(*) FROM device_domain WHERE device_id = 3
			AND domain IN ('cloudflare-dns.com', 'one.one', 'dns.google')`)
		r.want(3, `SELECT count(*) FROM device_domain`)

		toHour(8)
		if sent := r.sent.all(); len(sent) != 1 || sent[0].title != "3 unusual things on your network" ||
			!strings.Contains(sent[0].body, "device 1: Tried to reach Quad9's encrypted DNS and was refused.") {
			t.Fatalf("digests = %q", sent)
		}
		r.record(elsewhere(1, "dns.quad9.net", true, time.Now()), query(1, "new.com", time.Now()))
		toHour(8)
		if sent := r.sent.all(); len(sent) != 2 || sent[1].title != "1 unusual thing on your network" ||
			!strings.Contains(sent[1].body, "Asked for new") {
			t.Errorf("digests = %q", sent)
		}
		r.wantSignals(1, "bypass quad9 open 2", "new_destination new.com open 1")
		// The registry was asked for another signal's domain meanwhile, never for a provider.
		if got := r.names.all(); len(got) == 0 || slices.ContainsFunc(got, func(d string) bool { return d != "new.com" }) {
			t.Errorf("age asked of %q", got)
		}
	})
}

// Every Apple device looks up Private Relay, also with the relay switched off: no signal, answered or refused.
func TestBypass_notForPrivateRelay(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		now := time.Now()
		r.record(elsewhere(3, "mask.icloud.com", false, now), elsewhere(3, "mask-h2.icloud.com", false, now),
			elsewhere(3, "mask.icloud.com", true, now), elsewhere(3, "dns.google", false, now))
		r.wantSignals(3, "bypass google open 1")
		// What was answered is learned like any other name.
		r.must(r.e.Flush(t.Context()))
		r.want(1, `SELECT count(*) FROM device_domain WHERE device_id = 3 AND domain = 'icloud.com'`)
	})
}

// A resolver only a list of the owner's knows: refused, but whose it is nobody can say.
func TestBypass_notForAListedResolver(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.start()
		now := time.Now()
		r.record(elsewhere(3, "dns.resolver.example", true, now), elsewhere(3, "dns.google", true, now))
		r.wantSignals(3, "bypass google open 1")
	})
}

func TestBypass_neverEscalates(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(elsewhere(1, "dns.google", true, now))
		r.record(burst(1, now)...)
		r.record(elsewhere(1, "dns.google", true, now), elsewhere(1, "dns.quad9.net", true, now))
		r.wantSignals(1, "bypass google open 1", "nx_burst  open 1", "bypass quad9 open 1")
		if got := r.opened.all(); len(got) != 0 {
			t.Errorf("incidents = %q", got)
		}
		// Nor does it join one that others open.
		r.record(lookups(1, "a.com", now)...)
		r.record(elsewhere(1, "dns.google", true, now))
		r.want(0, `SELECT count(*) FROM signal WHERE kind = 'bypass' AND state <> 'open'`)
		r.want(1, `SELECT count(*) FROM incident`)
	})
}

func TestBypass_isNeverRated(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		var asked notes[string]
		r.opt.Verdict = func(_ context.Context, in VerdictInput) (string, error) {
			asked.add(in.Kind)
			return store.VerdictLikelyHarmless, nil
		}
		r.start()
		now := time.Now()
		r.record(elsewhere(1, "dns.google", true, now), query(1, "new.com", now))
		r.want(1, `SELECT count(*) FROM signal WHERE kind = 'bypass' AND counted_at IS NOT NULL AND damped = 0`)
		// The backlog leaves it out as well.
		r.stop()
		r.exec(`UPDATE signal SET verdict = NULL`)
		r.start()
		if got := asked.all(); !slices.Equal(got, []string{store.SignalNewDestination, store.SignalNewDestination}) {
			t.Errorf("rated %q", got)
		}
	})
}

func TestBypass_normal(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(elsewhere(3, "dns.google", false, now))
		r.must(r.e.MarkNormal(t.Context(), r.signalID(store.SignalBypass)))
		r.record(elsewhere(3, "dns.google", false, now.Add(time.Second)), elsewhere(3, "dns.google", true, now),
			elsewhere(3, "dns.quad9.net", false, now), elsewhere(1, "dns.google", true, now))
		r.wantSignals(3, "bypass google normal 1", "bypass quad9 open 1")
		r.wantSignals(1, "bypass google open 1")
		// After a dismissal the next one tells again.
		r.must(r.e.Dismiss(t.Context(), r.signalID(store.SignalBypass)))
		r.record(elsewhere(1, "dns.google", true, now))
		r.wantSignals(1, "bypass google dismissed 1", "bypass google open 1")
	})
}

// Refused by the freeze it is both; let through by a pause it is only this, and nothing is learned.
func TestBypass_frozenAndPaused(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		frozen := refusal(1, "dns.google", "dns.google", now)
		frozen.OwnDNS = true
		r.record(frozen)
		r.wantSignals(1, "bypass google open 1", "frozen dns.google open 1")
		r.want(1, `SELECT count(*) FROM signal WHERE kind = 'bypass' AND detail = '{}'`)

		passed := elsewhere(2, "dns.google", false, now)
		passed.Passed = event.AdBlocked
		r.record(passed)
		r.wantSignals(2, "bypass google open 1")
		r.must(r.e.Flush(t.Context()))
		r.want(0, `SELECT count(*) FROM device_domain`)
	})
}

func TestBypass_reason(t *testing.T) {
	for _, c := range []struct{ id, detail, want string }{
		{"google", `{}`, "Looks up Google's encrypted DNS: it may ask its questions there, past this server."},
		{"google", `{"refused":true}`, "Tried to reach Google's encrypted DNS and was refused."},
		{"gone", `{"refused":true}`, "Tried to reach gone's encrypted DNS and was refused."},
	} {
		if got := Reason(store.SignalBypass, c.id, c.detail); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.id, c.detail, got, c.want)
		}
	}
}

func TestVPN(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		now := time.Now()
		// Also while it learns, once for each provider; a website or a sibling of the app's host says nothing.
		r.record(query(3, "api.nordvpn.com", now), query(3, "api.nordvpn.com", now.Add(time.Second)),
			query(3, "serverlist.piaservers.net", now), query(3, "api.privateinternetaccess.com", now),
			query(3, "www.nordvpn.com", now), query(3, "mail.proton.me", now))
		r.wantSignals(3, "vpn nordvpn open 1", "vpn pia open 1")
		r.want(0, `SELECT count(*) FROM normal`)

		// Also when a list blocks it, which teaches nothing.
		blocked := query(1, "vpn-api.proton.me", now)
		blocked.Result, blocked.Rule = event.AdBlocked, "proton.me"
		r.record(blocked)
		r.wantSignals(1, "vpn proton open 1")
		r.must(r.e.Flush(t.Context()))
		r.want(0, `SELECT count(*) FROM device_domain WHERE device_id = 1 AND domain = 'proton.me'`)

		toHour(8)
		if sent := r.sent.all(); len(sent) != 1 || !strings.Contains(sent[0].body,
			"device 1: Looks up Proton VPN's app servers: it may use this VPN, and then its lookups go past this server.") {
			t.Errorf("digests = %q", sent)
		}
		if got := r.names.all(); len(got) != 0 {
			t.Errorf("age asked of %q", got)
		}
	})
}

func TestRecord_banned(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		// Each would raise a signal on any other device; the last one, from another device, shows they were handled.
		for _, name := range []string{"api.nordvpn.com", "dns.google"} {
			ev := query(3, name, time.Now())
			ev.Result, ev.Banned = event.AdBlocked, true
			r.record(ev)
		}
		other := query(1, "api.nordvpn.com", time.Now())
		other.Result = event.AdBlocked
		r.record(other)
		r.wantSignals(1, "vpn nordvpn open 1")
		r.wantSignals(3)
		r.must(r.e.Flush(t.Context()))
		r.want(0, `SELECT count(*) FROM device_domain WHERE device_id = 3`)
	})
}

func TestVPN_neverEscalatesNorIsRated(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		var asked notes[string]
		r.opt.Verdict = func(_ context.Context, in VerdictInput) (string, error) {
			asked.add(in.Kind)
			return store.VerdictUnclear, nil
		}
		vpn := func(name string) event.Event {
			ev := query(1, name, time.Now())
			ev.Result = event.AdBlocked // else its domain is a new destination too
			return ev
		}
		r.start()
		r.record(vpn("api.nordvpn.com"), vpn("api.surfshark.com"), vpn("api.mullvad.net"))
		r.record(burst(1, time.Now())...)
		if got := r.opened.all(); len(got) != 0 {
			t.Errorf("incidents = %q", got)
		}
		// Nor does it join one that others open.
		r.record(lookups(1, "a.com", time.Now())...)
		r.want(1, `SELECT count(*) FROM incident`)
		r.want(3, `SELECT count(*) FROM signal WHERE kind = 'vpn' AND state = 'open' AND counted_at IS NOT NULL`)
		// The backlog leaves it out as well.
		r.stop()
		r.start()
		if got := asked.all(); len(got) == 0 || slices.Contains(got, store.SignalVPN) {
			t.Errorf("rated %q", got)
		}
	})
}

func TestVPN_normal(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(query(3, "api.nordvpn.com", now))
		r.must(r.e.MarkNormal(t.Context(), r.signalID(store.SignalVPN)))
		r.record(query(3, "api.nordvpn.com", now.Add(2*time.Hour)), query(3, "api.surfshark.com", now))
		r.wantSignals(3, "vpn nordvpn normal 1", "vpn surfshark open 1")
	})
}

func TestMarkNormal_allowsAFrozenDevice(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		var (
			allowed notes[string]
			fail    error
		)
		r.opt.AllowFrozen = func(_ context.Context, id int64, domain string) error {
			// As the devices do: a merge holds their lock and waits for the engine's.
			r.e.Forget(id)
			allowed.add(fmt.Sprintf("%d %s", id, domain))
			return fail
		}
		r.start()
		now := time.Now()
		r.exec(`UPDATE device SET frozen_at = 1 WHERE id = 1`)
		r.record(refusal(1, "new.com", "new.com", now))
		fail = errors.New("disk full")
		if err := r.e.MarkNormal(t.Context(), r.signalID(store.SignalFrozen)); !errors.Is(err, fail) {
			t.Errorf("err = %v", err)
		}
		r.wantSignals(1, "frozen new.com open 1")
		fail = nil
		r.must(r.e.MarkNormal(t.Context(), r.signalID(store.SignalFrozen)))
		r.wantSignals(1, "frozen new.com normal 1")
		r.want(0, `SELECT count(*) FROM normal`)
		if got := allowed.all(); !slices.Equal(got, []string{"1 new.com", "1 new.com"}) {
			t.Errorf("allowed %q", got)
		}
		// Taken from its domains again, it is told again.
		r.record(refusal(1, "new.com", "new.com", now.Add(time.Minute)))
		r.wantSignals(1, "frozen new.com normal 1", "frozen new.com open 1")

		// No longer frozen: there is nothing to allow.
		r.exec(`UPDATE device SET frozen_at = NULL`)
		r.must(r.e.MarkNormal(t.Context(), r.signalID(store.SignalFrozen)))
		r.wantSignals(1, "frozen new.com normal 1", "frozen new.com normal 1")
		// Nor for another kind.
		r.exec(`UPDATE device SET frozen_at = 1 WHERE id = 1`)
		r.record(burst(1, now)...)
		r.must(r.e.MarkNormal(t.Context(), r.signalID(store.SignalNXBurst)))
		if got := allowed.all(); len(got) != 2 {
			t.Errorf("allowed %q", got)
		}
	})
}

func TestFlush(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		r.record(query(1, "www.new.com", time.Now()))
		r.want(0, `SELECT count(*) FROM device_domain`)
		r.must(r.e.Flush(t.Context()))
		r.want(1, `SELECT count(*) FROM device_domain WHERE domain = 'new.com' AND queries = 1`)
		r.must(r.e.Flush(t.Context()))
		time.Sleep(flushEvery)
		synctest.Wait()
		r.want(1, `SELECT queries FROM device_domain`) // written once

		r.record(query(1, "www.new.com", time.Now()))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := r.e.Flush(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v", err)
		}
	})
}

func TestSettings(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.exec(`DELETE FROM setting WHERE key = ?`, keyWeeklySummary)
		r.start()
		if s, err := r.e.Settings(t.Context()); err != nil || s != (Settings{Normal, 8, true, true}) {
			t.Errorf("defaults = %v, %v", s, err)
		}
		for _, s := range []Settings{{"max", 8, true, true}, {Normal, 24, true, true}, {Normal, -1, true, true}} {
			if err := r.e.SetSettings(t.Context(), s); !errors.Is(err, ErrInvalid) {
				t.Errorf("%v: %v", s, err)
			}
		}
		r.record(burst(1, time.Now())[:15]...)
		r.wantSignals(1)
		high := Settings{High, 0, false, false}
		r.must(r.e.SetSettings(t.Context(), high))
		r.record(burst(1, time.Now())[15:16]...)
		r.wantSignals(1, "nx_burst  open 1")
		if s, err := New(r.opt).Settings(t.Context()); err != nil || s != high {
			t.Errorf("stored = %v, %v", s, err)
		}
	})
}

func TestFullBuffer(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		entered, release := make(chan struct{}, 10), make(chan struct{})
		r.opt.Buffer = 2
		r.opt.Device = func(context.Context, netip.Addr, time.Time) (int64, error) {
			entered <- struct{}{}
			<-release
			return 1, nil
		}
		r.start()
		r.e.Record(query(1, "a.com", time.Now()))
		waittest.Done(t, "worker blocked", entered)
		for range 5 {
			r.e.Record(query(1, "a.com", time.Now())) // would hang the bubble if it waited
		}
		if n, last := r.e.Dropped(); n != 3 || last.IsZero() {
			t.Errorf("dropped = %d, %s, want 3", n, last)
		}
		close(release)
		r.stop()
		r.want(3, `SELECT queries FROM device_domain`)
		time.Sleep(time.Hour)
		if n, last := r.e.Dropped(); n != 0 || last.IsZero() {
			t.Errorf("an hour later: %d, %s", n, last)
		}
	})
}

func TestFailedWrites(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		now := time.Now()
		r.knows(1, now.Add(-day), "a.com")
		r.start()
		r.exec(`CREATE TRIGGER broken_domain BEFORE UPDATE ON device BEGIN SELECT RAISE(ABORT, 'no'); END`)
		r.exec(`CREATE TRIGGER broken_signal BEFORE INSERT ON signal BEGIN SELECT RAISE(ABORT, 'no'); END`)
		r.e.Record(query(1, "a.com", now))
		r.e.Record(query(1, "a.com", now))
		r.e.Record(query(1, "new.com", now)) // its signal cannot be written
		synctest.Wait()
		if n, _ := r.e.Dropped(); n != 1 {
			t.Errorf("dropped = %d before the flush, want 1", n)
		}
		time.Sleep(3 * flushEvery) // several tries, each event counted once
		synctest.Wait()
		if n, _ := r.e.Dropped(); n != 3 {
			t.Errorf("dropped = %d, want 3", n)
		}
		// Recovered: the profile is caught up, and the new domain is still new.
		r.exec(`DROP TRIGGER broken_domain`)
		r.exec(`DROP TRIGGER broken_signal`)
		r.e.Record(query(1, "new.com", now))
		time.Sleep(flushEvery)
		synctest.Wait()
		r.wantSignals(1, "new_destination new.com open 1")
		r.want(3, `SELECT queries FROM device_domain WHERE domain = 'a.com'`)
	})
}

func TestUnknownDevice(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		r.record(query(99, "a.com", time.Now())) // deleted since it was resolved
		r.record(query(1, "a.com", time.Now()), query(2, "b.com", time.Now()))
		// Deleted with changes in memory: the others are written all the same.
		r.exec(`DELETE FROM device WHERE id = 1`)
		time.Sleep(flushEvery)
		synctest.Wait()
		r.want(1, `SELECT count(*) FROM device_domain`)
		if n, _ := r.e.Dropped(); n != 0 {
			t.Errorf("dropped = %d", n)
		}
		if held, _ := r.inMemory(1, ""); held {
			t.Error("the deleted device is still in memory")
		}
		r.stop()

		r.opt.Device = func(context.Context, netip.Addr, time.Time) (int64, error) { return 0, errors.New("no") }
		r.start()
		r.e.Record(query(2, "a.com", time.Now()))
		synctest.Wait()
		if n, _ := r.e.Dropped(); n != 1 {
			t.Errorf("dropped = %d, want 1", n)
		}
	})
}

func TestPrune(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		now := time.Now()
		ago := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
		r.exec(`INSERT INTO signal (id, device_id, kind, subject, state, first_seen, last_seen, closed_at) VALUES
			(1, 1, 'beacon', 'a', 'open', 1, ?, NULL), (2, 1, 'beacon', 'b', 'open', 1, ?, NULL),
			(3, 1, 'beacon', 'c', 'dismissed', 1, 1, ?), (4, 1, 'beacon', 'd', 'dismissed', 1, 1, ?)`,
			ago(14*day+1e6), ago(14*day), ago(90*day+1e6), ago(90*day))
		r.exec(`INSERT INTO normal (id, device_id, kind, subject, source, created_at, last_seen) VALUES
			(1, 1, 'beacon', 'a', 'learned', 1, ?), (2, 1, 'beacon', 'b', 'learned', 1, ?), (3, 1, 'beacon', 'c', 'owner', 1, 1)`,
			ago(90*day+1e6), ago(90*day))
		r.exec(`WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
			INSERT INTO device_domain (device_id, domain, first_seen, last_seen) SELECT 1, i, 1, ? FROM n`,
			2*pruneChunk+1, ago(90*day+1e6))
		r.knows(1, now.Add(-90*day), "kept.com")
		r.start() // prunes at once
		r.want(1, `SELECT count(*) FROM signal WHERE id = 1 AND state = 'expired' AND closed_at = ?`, now.UnixMilli())
		r.want(1, `SELECT count(*) FROM signal WHERE id = 2 AND state = 'open'`)
		r.want(3, `SELECT count(*) FROM signal WHERE id <> 3`)
		r.want(3, `SELECT count(*) FROM signal`)
		r.want(5, `SELECT sum(id) FROM normal`)
		r.want(1, `SELECT count(*) FROM device_domain`)
		time.Sleep(pruneEvery) // and again
		synctest.Wait()
		r.want(2, `SELECT count(*) FROM signal WHERE state = 'expired'`)
	})
}

// A signal goes with its incident: only once that is resolved.
func TestPrune_signalsOfAnOpenIncident(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.exec(`INSERT INTO incident (id, device_id, indicator, kind, class, state, count, first_seen, last_seen) VALUES
			(1, 1, 'behaviour', 'behaviour', 'threat', 'open', 1, 1, 1),
			(2, 1, 'behaviour', 'behaviour', 'threat', 'resolved', 1, 1, 1)`)
		r.exec(`INSERT INTO signal (id, device_id, kind, subject, state, first_seen, last_seen, closed_at, incident_id) VALUES
			(1, 1, 'beacon', 'a', 'escalated', 1, 1, ?1, 1), (2, 1, 'beacon', 'b', 'normal', 1, 1, ?1, 1),
			(3, 1, 'beacon', 'c', 'escalated', 1, 1, ?1, 2), (4, 1, 'beacon', 'd', 'escalated', 1, 1, ?1, NULL)`,
			time.Now().Add(-91*day).UnixMilli())
		r.start() // prunes at once
		r.want(2, `SELECT count(*) FROM signal`)
		r.want(2, `SELECT count(*) FROM signal WHERE incident_id = 1`)
		r.exec(`UPDATE incident SET state = 'resolved'`)
		time.Sleep(pruneEvery)
		synctest.Wait()
		r.want(0, `SELECT count(*) FROM signal`)
	})
}

func TestSetKeepSignals(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		now := time.Now()
		closed := func(id int, age time.Duration) {
			r.exec(`INSERT INTO signal (id, device_id, kind, subject, state, first_seen, last_seen, closed_at)
				VALUES (?, 1, 'beacon', ?1, 'dismissed', 1, 1, ?)`, id, now.Add(-age).UnixMilli())
		}
		prune := func() {
			time.Sleep(pruneEvery)
			synctest.Wait()
		}
		closed(1, 20*day)
		closed(2, 40*day)
		r.knows(1, now.Add(-40*day), "kept.com")
		r.exec(`INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
			VALUES (1, 'beacon', 'a', 'learned', 1, ?)`, now.Add(-40*day).UnixMilli())
		r.start()
		r.want(2, `SELECT count(*) FROM signal`)

		r.e.SetKeepSignals(30 * day)
		r.e.SetKeepSignals(0)
		r.e.SetKeepSignals(-day)
		prune()
		r.want(1, `SELECT count(*) FROM signal`)
		r.want(1, `SELECT count(*) FROM signal WHERE id = 1`)
		r.want(1, `SELECT count(*) FROM device_domain`)
		r.want(1, `SELECT count(*) FROM normal`)

		// Longer than the profile, which goes after 90 days all the same.
		r.e.SetKeepSignals(180 * day)
		closed(3, 120*day)
		closed(4, 200*day)
		r.knows(1, now.Add(-120*day), "gone.com")
		prune()
		r.want(2, `SELECT count(*) FROM signal`)
		r.want(0, `SELECT count(*) FROM signal WHERE id = 4`)
		r.want(1, `SELECT count(*) FROM device_domain`)
		r.want(1, `SELECT count(*) FROM device_domain WHERE domain = 'kept.com'`)
	})
}

func TestPrune_domainAges(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.opt.Registered = nil
		now := time.Now()
		old := now.Add(-90*day - time.Second).UnixMilli()
		r.exec(`WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
			INSERT INTO domain_age (domain, registered_at, checked_at) SELECT 'd' || i, 1, ? FROM n`, 2*pruneChunk+1, old)
		r.exec(`INSERT INTO domain_age (domain, registered_at, checked_at) VALUES
			('fresh.com', 1, ?2), ('open.com', 1, ?1), ('closed.com', NULL, ?1)`, old, now.Add(-90*day).UnixMilli())
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, closed_at) VALUES
			(1, 'beacon', 'open.com', 'open', ?1, ?1, NULL), (1, 'beacon', 'closed.com', 'dismissed', ?1, ?1, ?1)`, now.UnixMilli())
		r.start()
		r.want(2, `SELECT count(*) FROM domain_age`)
		r.want(2, `SELECT count(*) FROM domain_age WHERE domain IN ('fresh.com', 'open.com')`)
	})
}

func TestMemoryIsFreed(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		now := time.Now()
		r.knows(1, now.Add(-90*day), "old.com")
		r.start()
		r.record(query(1, "a.com", now))
		r.e.sweep(now.Add(2 * day))
		if held, _ := r.inMemory(1, ""); !held {
			t.Error("a device with changes not written was freed")
		}
		time.Sleep(pruneEvery)
		synctest.Wait()
		_, old := r.inMemory(1, "old.com")
		if _, fresh := r.inMemory(1, "a.com"); old || !fresh {
			t.Error("the pruned domain is still in memory")
		}
		time.Sleep(day)
		synctest.Wait()
		if held, _ := r.inMemory(1, ""); held {
			t.Error("an idle device is still in memory")
		}
	})
}

func TestForget(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(query(1, "a.com", now), query(2, "b.com", now))
		time.Sleep(flushEvery)
		synctest.Wait()
		// As after a merge: the rows changed behind the engine's back.
		r.knows(2, now, "merged.com")
		r.e.Forget(1, 2)
		if held, _ := r.inMemory(2, ""); held {
			t.Error("still in memory")
		}
		r.record(query(2, "merged.com", now), query(2, "b.com", now))
		r.wantSignals(2, "new_destination b.com open 1")
	})
}

// What the engine had not written of two devices when they were merged goes to the one that is left.
func TestMerged_keepsWhatWasNotWritten(t *testing.T) {
	merge := func(r *rig) {
		r.exec(`UPDATE device_domain SET device_id = 2 WHERE device_id = 3`)
		r.exec(`DELETE FROM device WHERE id = 3`)
		r.e.Merged(3, 2)
	}
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		now := time.Now()
		r.record(query(3, "a.com", now), query(3, "both.com", now), query(2, "both.com", now.Add(time.Second)))
		if held, has := r.inMemory(3, "a.com"); !held || !has {
			t.Fatal("nothing in memory")
		}
		r.want(0, `SELECT count(*) FROM device_domain`) // so nothing is written yet
		merge(r)
		for id := range int64(4) {
			if held, _ := r.inMemory(id, ""); held {
				t.Errorf("device %d is still in memory", id)
			}
		}
		r.want(2, `SELECT count(*) FROM device_domain WHERE device_id = 2`)
		r.want(1, `SELECT queries FROM device_domain WHERE domain = 'a.com'`)
		r.want(2, `SELECT queries FROM device_domain WHERE domain = 'both.com'`)
		r.want(now.UnixMilli(), `SELECT first_seen FROM device_domain WHERE domain = 'both.com'`)
		r.want(20000101, `SELECT last_active_day FROM device WHERE id = 2`)
		// Written once.
		time.Sleep(flushEvery)
		synctest.Wait()
		r.want(2, `SELECT queries FROM device_domain WHERE domain = 'both.com'`)
		if n, _ := r.e.Dropped(); n != 0 {
			t.Errorf("dropped = %d", n)
		}
	})
	t.Run("a failure is counted", func(t *testing.T) {
		inBubble(t, func(t *testing.T, r *rig) {
			r.opt.Registered = nil
			r.start()
			r.record(query(3, "a.com", time.Now()), query(3, "b.com", time.Now()))
			r.exec(`CREATE TRIGGER broken BEFORE INSERT ON device_domain BEGIN SELECT raise(ABORT, 'broken'); END`)
			merge(r)
			if n, _ := r.e.Dropped(); n != 2 {
				t.Errorf("dropped = %d, want 2", n)
			}
		})
	})
}

// says is a model with one answer to everything.
func says(verdict string) func(context.Context, VerdictInput) (string, error) {
	return func(context.Context, VerdictInput) (string, error) { return verdict, nil }
}

// hanging is a model that answers only when told to, whatever becomes of ctx.
type hanging struct {
	asked  chan VerdictInput
	limit  chan time.Duration // what the call was given
	answer chan string        // "" is an error
}

func hang() hanging {
	return hanging{make(chan VerdictInput, 100), make(chan time.Duration, 100), make(chan string)}
}

func (h hanging) verdict(ctx context.Context, in VerdictInput) (string, error) {
	at, _ := ctx.Deadline()
	h.asked <- in
	h.limit <- time.Until(at)
	if v := <-h.answer; v != "" {
		return v, nil
	}
	return "", errors.New("no verdict")
}

func (h hanging) reply(verdict string) {
	h.answer <- verdict
	synctest.Wait()
}

func TestVerdict_damps(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.opt.Verdict = func(context.Context, VerdictInput) (string, error) {
			// Would hang if the engine held its lock.
			r.e.mu.Lock()
			defer r.e.mu.Unlock()
			return store.VerdictLikelyHarmless, nil
		}
		now := time.Now()
		r.knows(2, now.Add(-day), "c2.com")
		r.old("a.com", "b.com", "c2.com")
		r.start()
		// Each next to a signal of another kind, which counts all the same: without damping these are two incidents.
		r.record(query(1, "a.com", now))
		r.record(burst(1, now)...)
		r.record(beacon(2, "c2.com", now)...)
		r.record(lookups(2, "c2.com", now)...)
		r.record(beacon(2, "c2.com", now.Add(130*time.Minute))...) // a repeat neither
		r.want(4, `SELECT count(*) FROM signal WHERE state = 'open' AND verdict = 'likely_harmless' AND verdict_at = ?1
			AND counted_at = ?1`, now.UnixMilli())
		r.want(2, `SELECT count(*) FROM signal WHERE damped = 1 AND kind IN ('new_destination', 'beacon')`)
		r.wantSignals(2, "beacon c2.com open 2", "lookup_data c2.com open 1")
		if len(r.opened.all()) != 0 {
			t.Errorf("incidents = %q", r.opened.all())
		}
		toHour(8)
		sent := r.sent.all()
		if len(sent) != 1 || sent[0].title != "2 unusual things on your network" ||
			!strings.Contains(sent[0].body, "do not exist") || !strings.Contains(sent[0].body, "long random names") {
			t.Errorf("digests = %q", sent)
		}
		r.want(0, `SELECT count(*) FROM signal WHERE damped = 1 AND digested_at IS NOT NULL`)

		// The two undamped kinds together do escalate, without the damped ones.
		r.record(lookups(1, "b.com", time.Now())...)
		r.wantSignals(1, "new_destination a.com open 1", "nx_burst  escalated 1", "new_destination b.com open 1",
			"lookup_data b.com escalated 1")
	})
}

func TestVerdict_digestHourWithinTheWait(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		model := hang()
		r.opt.Verdict = model.verdict
		r.old("harmless.com")
		r.start()
		toHour(7)
		time.Sleep(59 * time.Minute)
		r.record(query(1, "harmless.com", time.Now()), query(2, "unclear.com", time.Now()))
		toHour(8)
		r.want(20000102, `SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?`, keyDigestDay)
		r.want(2, `SELECT count(*) FROM signal WHERE counted_at IS NULL AND digested_at IS NULL`)
		model.reply(store.VerdictLikelyHarmless)
		model.reply(store.VerdictUnclear)
		if len(r.sent.all()) != 0 {
			t.Errorf("digests = %q", r.sent.all())
		}
		toHour(8)
		if sent := r.sent.all(); len(sent) != 1 || !strings.Contains(sent[0].body, "for unclear") || strings.Contains(sent[0].body, "\n") {
			t.Errorf("digests = %q", sent)
		}
	})
}

func TestVerdict_youngDomainAppearsLater(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		answer := make(chan struct{})
		r.opt.Registered = func(context.Context, string) (time.Time, bool, error) {
			<-answer
			return time.Now().Add(-day), true, nil
		}
		r.opt.Verdict = says(store.VerdictLikelyHarmless)
		now := time.Now()
		r.knows(2, now.Add(-day), "young.com")
		r.knows(1, now.Add(-day), "young.com")
		// Normal there, so this device gets no signal of its own about the age.
		r.exec(`INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
			VALUES (2, 'young_destination', 'young.com', 'owner', 1, 1)`)
		r.start()
		// Old by a date that no longer stands: it lapsed and was registered anew. The start would prune it.
		r.exec(`INSERT INTO domain_age (domain, registered_at, checked_at) VALUES ('young.com', 1, ?)`,
			now.Add(-ageStandsFor).UnixMilli())
		r.record(beacon(1, "young.com", now)...)
		r.record(beacon(2, "young.com", now)...)
		r.record(burst(2, now)...)
		r.want(2, `SELECT count(*) FROM signal WHERE damped = 1`)
		if len(r.opened.all()) != 0 {
			t.Fatalf("incidents = %q", r.opened.all())
		}
		close(answer)
		synctest.Wait()
		r.want(0, `SELECT count(*) FROM signal WHERE damped = 1`)
		r.wantSignals(1, "beacon young.com escalated 1", "young_destination young.com escalated 1")
		r.wantSignals(2, "beacon young.com escalated 1", "nx_burst  escalated 1")
		if len(r.opened.all()) != 2 {
			t.Errorf("incidents = %q", r.opened.all())
		}
		// Known by now.
		r.exec(`INSERT INTO device (id, name, first_seen, last_seen, learned_at) VALUES (4, 'late', 1, 1, 1)`)
		r.knows(4, now.Add(-day), "young.com")
		r.exec(`INSERT INTO normal (device_id, kind, subject, source, created_at, last_seen)
			VALUES (4, 'young_destination', 'young.com', 'owner', 1, 1)`)
		r.record(beacon(4, "young.com", now)...)
		r.want(1, `SELECT count(*) FROM signal WHERE device_id = 4 AND verdict = 'likely_harmless' AND damped = 0`)
	})
}

func TestVerdict_youngDomainWhileItWaits(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		model := hang()
		r.opt.Verdict = model.verdict
		r.registered["young.com"] = time.Now().Add(-day)
		r.start()
		r.record(query(1, "young.com", time.Now()))
		waittest.Done(t, "model asked", model.asked)
		// One message with both, as without a model.
		r.wantSignals(1, "new_destination young.com escalated 1", "young_destination young.com escalated 1")
		model.reply(store.VerdictLikelyHarmless)
		r.want(1, `SELECT count(*) FROM signal WHERE verdict = 'likely_harmless' AND damped = 0 AND state = 'escalated'`)
		r.want(1, `SELECT count(*) FROM signal WHERE verdict IS NULL AND kind = 'young_destination'`)
		if opened := r.opened.all(); len(opened) != 1 || strings.Count(opened[0].body, "\n") != 1 {
			t.Errorf("incidents = %q", opened)
		}
	})
}

func TestVerdict_youngByItsDate(t *testing.T) {
	for level, damped := range map[Level]int64{Low: 1, Normal: 0} { // 20 days are young only at Normal
		t.Run(string(level), func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				r.opt.Registered = nil // so there is never a signal of its age
				r.opt.Verdict = says(store.VerdictLikelyHarmless)
				now := time.Now()
				r.exec(`INSERT INTO domain_age (domain, registered_at, checked_at) VALUES ('young.com', ?, ?)`,
					now.Add(-20*day).UnixMilli(), now.UnixMilli())
				r.start()
				r.must(r.e.SetSettings(t.Context(), Settings{level, 8, true, false}))
				r.record(query(1, "young.com", now))
				r.want(1, `SELECT count(*) FROM signal WHERE verdict = 'likely_harmless' AND counted_at IS NOT NULL`)
				r.want(damped, `SELECT count(*) FROM signal WHERE damped = 1`)
			})
		})
	}
}

// A harmless verdict on a domain whose date is not known yet. The burst next to it makes an incident of the two as soon
// as the signal counts.
func TestVerdict_waitsForTheDate(t *testing.T) {
	const domain = "x.duckdns.org" // under a private suffix: no registry knows it
	young := []string{"new_destination " + domain + " escalated 1", "nx_burst  escalated 1",
		"young_destination " + domain + " escalated 1"}
	counted := []string{"new_destination " + domain + " escalated 1", "nx_burst  escalated 1"}
	for name, c := range map[string]struct {
		after   time.Duration // the registry answers
		age     time.Duration // 0 is an answer without a date
		fails   bool
		damped  int64
		counted time.Duration // after it was raised
		signals []string
	}{
		"no date": {after: time.Minute, counted: verdictWait, signals: counted},
		"failure": {after: time.Minute, fails: true, counted: verdictWait, signals: counted},
		"old": {after: time.Minute, age: 900 * day, damped: 1, counted: time.Minute,
			signals: []string{"new_destination " + domain + " open 1", "nx_burst  open 1"}},
		"old, too late": {after: verdictWait + time.Second, age: 900 * day, counted: verdictWait, signals: counted},
		"young":         {after: time.Minute, age: day, counted: time.Minute, signals: young},
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				r.opt.Verdict = says(store.VerdictLikelyHarmless)
				now := time.Now()
				r.opt.Registered = func(context.Context, string) (time.Time, bool, error) {
					time.Sleep(c.after - time.Since(now)) // the bubble's clock
					if c.fails {
						return time.Time{}, false, errors.New("no answer")
					}
					return now.Add(-c.age), c.age > 0, nil
				}
				r.start()
				r.record(query(1, domain, now))
				r.record(burst(1, now)...)
				waiting := `SELECT count(*) FROM signal WHERE kind = 'new_destination' AND verdict = 'likely_harmless'
					AND verdict_at = ? AND counted_at IS NULL AND damped = 0 AND state = 'open'`
				r.want(1, waiting, now.UnixMilli())
				time.Sleep(min(c.after, verdictWait) - time.Second)
				synctest.Wait()
				r.want(1, waiting, now.UnixMilli())
				if len(r.opened.all()) != 0 {
					t.Errorf("incidents before it counts = %q", r.opened.all())
				}
				time.Sleep(verdictWait)
				synctest.Wait()
				r.want(c.damped, `SELECT count(*) FROM signal WHERE damped = 1`)
				r.want(now.Add(c.counted).UnixMilli(), `SELECT counted_at FROM signal WHERE kind = 'new_destination'`)
				r.wantSignals(1, c.signals...)
				if got, want := len(r.opened.all()), 1-int(c.damped); got != want {
					t.Errorf("%d incidents, want %d: %q", got, want, r.opened.all())
				}
			})
		})
	}
}

// The date alone damps nothing: a signal without a verdict waits on for it.
func TestVerdict_dateBeforeTheVerdict(t *testing.T) {
	for verdict, damped := range map[string]int64{store.VerdictLikelyHarmless: 1, store.VerdictUnclear: 0} {
		t.Run(verdict, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				model := hang()
				r.opt.Verdict = model.verdict
				r.registered["a.com"] = time.Now().Add(-900 * day)
				r.start()
				r.record(query(1, "a.com", time.Now()))
				waittest.Done(t, "model asked", model.asked)
				r.want(1, `SELECT count(*) FROM domain_age WHERE registered_at IS NOT NULL`)
				r.want(1, `SELECT count(*) FROM signal WHERE counted_at IS NULL AND damped = 0`)
				model.reply(verdict)
				r.want(damped, `SELECT damped FROM signal WHERE counted_at IS NOT NULL`)
			})
		})
	}
}

func TestVerdict_noDateToWaitFor(t *testing.T) {
	for name, set := range map[string]func(r *rig){
		"nobody to ask": func(r *rig) { r.opt.Registered = nil },
		"switched off":  func(r *rig) { r.exec(`INSERT INTO setting (key, value) VALUES (?, 'false')`, keyRDAP) },
	} {
		t.Run(name, func(t *testing.T) {
			inBubble(t, func(_ *testing.T, r *rig) {
				set(r)
				r.opt.Verdict = says(store.VerdictLikelyHarmless)
				r.start()
				now := time.Now()
				r.record(query(1, "a.com", now))
				r.want(1, `SELECT count(*) FROM signal WHERE verdict = 'likely_harmless' AND damped = 0 AND counted_at = ?`,
					now.UnixMilli())
			})
		})
	}
}

// The same day with every model that damps nothing: what it says changes neither an incident nor a message.
func TestVerdict_raisesNothing(t *testing.T) {
	type outcome struct {
		opened, sent []message
		signals      [][]string
	}
	run := func(t *testing.T, verdict func(context.Context, VerdictInput) (string, error), pills int64) (o outcome) {
		inBubble(t, func(_ *testing.T, r *rig) {
			r.opt.Verdict = verdict
			r.registered["young.com"] = time.Now().Add(-day)
			r.start()
			now := time.Now()
			r.record(query(1, "a.com", now))
			r.record(burst(1, now)...)
			r.record(lookups(1, "a.com", now)...)
			r.record(query(2, "b.com", now), query(2, "c.com", now))
			toHour(8)
			r.record(query(2, "young.com", time.Now()))
			time.Sleep(askEvery)
			toHour(8)
			r.want(0, `SELECT count(*) FROM signal WHERE damped = 1 OR counted_at IS NULL OR counted_at - first_seen > 5000`)
			r.want(pills, `SELECT count(*) FROM signal WHERE verdict IS NOT NULL`)
			o = outcome{r.opened.all(), r.sent.all(), [][]string{r.signals(1), r.signals(2)}}
		})
		return o
	}
	want := run(t, nil, 0)
	if len(want.opened) != 3 || len(want.sent) != 1 {
		t.Fatalf("without a model: incidents %q, digests %q", want.opened, want.sent)
	}
	for name, c := range map[string]struct {
		verdict func(context.Context, VerdictInput) (string, error)
		pills   int64
	}{
		"malicious": {says(store.VerdictLikelyMalicious), 6},
		"unclear":   {says(store.VerdictUnclear), 6},
		"nonsense":  {says("harmless"), 0},
		"failing":   {func(context.Context, VerdictInput) (string, error) { return "", errors.New("no") }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := run(t, c.verdict, c.pills)
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("got\n%v\nwant\n%v", got, want)
			}
		})
	}
}

func TestVerdict_hangingModel(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		model := hang()
		r.opt.Verdict = model.verdict
		r.start()
		now := time.Now()
		r.record(query(1, "a.com", now))
		r.record(burst(1, now)...)
		r.record(query(2, "b.com", now))
		waittest.Done(t, "model asked", model.asked)
		if limit := <-model.limit; limit != verdictWait {
			t.Errorf("the call got %s", limit)
		}
		time.Sleep(verdictWait - time.Second)
		synctest.Wait()
		r.want(3, `SELECT count(*) FROM signal WHERE counted_at IS NULL AND state = 'open'`)
		// Lookups are worked all the while.
		r.record(query(2, "a.com", time.Now()))
		if _, has := r.inMemory(2, "a.com"); !has {
			t.Error("a lookup waits for the model")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		r.want(3, `SELECT count(*) FROM signal WHERE counted_at = ?`, now.Add(verdictWait).UnixMilli())
		r.wantSignals(1, "new_destination a.com escalated 1", "nx_burst  escalated 1")
		r.wantSignals(2, "new_destination b.com open 1")

		// Too late to damp: only the pill.
		for range 3 {
			model.reply(store.VerdictLikelyHarmless)
		}
		r.want(3, `SELECT count(*) FROM signal WHERE verdict = 'likely_harmless' AND damped = 0 AND counted_at = ?`,
			now.Add(verdictWait).UnixMilli())
		if len(r.opened.all()) != 1 {
			t.Errorf("incidents = %q", r.opened.all())
		}
		toHour(8)
		if sent := r.sent.all(); len(sent) != 1 || !strings.Contains(sent[0].body, "for b") {
			t.Errorf("digests = %q", sent)
		}
	})
}

func TestVerdict_fullQueue(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		model := hang()
		r.opt.Verdict = model.verdict
		r.start()
		r.record(query(1, "a.com", time.Now()))
		waittest.Done(t, "model asked", model.asked)
		for range verdictBuffer {
			r.e.unrated <- 99
		}
		r.record(query(2, "b.com", time.Now()))
		r.want(1, `SELECT count(*) FROM signal WHERE counted_at IS NOT NULL AND subject = 'b.com'`)
		r.want(1, `SELECT count(*) FROM signal WHERE counted_at IS NULL AND subject = 'a.com'`)
		model.reply(store.VerdictUnclear)
	})
}

func TestVerdict_closedMeanwhile(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		model := hang()
		r.opt.Verdict = model.verdict
		r.start()
		now := time.Now()
		r.record(query(1, "a.com", now))
		waittest.Done(t, "model asked", model.asked)
		r.record(burst(1, now)...)
		r.must(r.e.Dismiss(t.Context(), r.signalID(store.SignalNewDestination)))
		model.reply(store.VerdictLikelyMalicious)
		waittest.Done(t, "model asked for the next", model.asked)
		model.reply(store.VerdictUnclear)
		r.want(1, `SELECT count(*) FROM signal WHERE kind = 'nx_burst' AND verdict = 'unclear' AND counted_at IS NOT NULL`)
		r.want(1, `SELECT count(*) FROM signal WHERE subject = 'a.com' AND verdict IS NULL AND counted_at IS NULL`)
		r.wantSignals(1, "new_destination a.com dismissed 1", "nx_burst  open 1")
		if len(r.opened.all()) != 0 {
			t.Errorf("incidents = %q", r.opened.all())
		}
	})
}

func TestVerdict_deviceGoneMeanwhile(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		model := hang()
		r.opt.Verdict = model.verdict
		r.start()
		now := time.Now()
		r.record(query(1, "a.com", now))
		waittest.Done(t, "model asked", model.asked)
		r.record(burst(1, now)...)
		id := r.signalID(store.SignalNewDestination)
		r.exec(`DELETE FROM device WHERE id = 1`)
		r.e.Forget(1)
		time.Sleep(time.Second)
		// SQLite gives the id again.
		r.record(query(2, "a.com", time.Now()))
		r.want(id, `SELECT id FROM signal`)
		model.reply(store.VerdictLikelyHarmless)
		r.want(1, `SELECT count(*) FROM signal WHERE verdict IS NULL AND counted_at IS NULL`)
		// The deleted burst is not asked about, the new signal is.
		model.reply(store.VerdictUnclear)
		r.want(1, `SELECT count(*) FROM signal WHERE verdict = 'unclear'`)
		if n := len(model.asked); n != 1 {
			t.Errorf("asked %d more times, want 1", n)
		}
		time.Sleep(flushEvery)
		synctest.Wait()
		if n, _ := r.e.Dropped(); n != 0 {
			t.Errorf("dropped = %d", n)
		}
	})
}

func TestVerdict_mergedWhileItWaits(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		model := hang()
		r.opt.Verdict = model.verdict
		r.start()
		now := time.Now()
		r.record(query(1, "a.com", now))
		waittest.Done(t, "model asked", model.asked)
		r.record(burst(2, now)...)
		r.exec(`UPDATE signal SET device_id = 2`)
		r.exec(`DELETE FROM device WHERE id = 1`)
		r.e.Forget(1, 2)
		time.Sleep(verdictWait)
		synctest.Wait()
		r.wantSignals(2, "new_destination a.com escalated 1", "nx_burst  escalated 1")
		model.reply(store.VerdictUnclear)
		model.reply(store.VerdictUnclear)
	})
}

func TestVerdict_asksAgain(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		var asked notes[string]
		var up atomic.Bool
		r.opt.Verdict = func(_ context.Context, in VerdictInput) (string, error) {
			asked.add(in.Subject)
			if !up.Load() || in.Subject == "never.com" {
				return "", errors.New("no")
			}
			return store.VerdictLikelyHarmless, nil
		}
		// Left behind by the last run: one whose time is over, one that has some left, and none for a young domain.
		now := time.Now()
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen) VALUES
			(1, 'beacon', 'never.com', 'open', ?1, ?1), (2, 'beacon', 'fresh.com', 'open', ?2, ?2)`,
			now.Add(-verdictWait).UnixMilli(), now.Add(-time.Minute).UnixMilli())
		r.old("fresh.com", "new.com")
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, counted_at) VALUES
			(3, 'young_destination', 'young.com', 'open', ?1, ?1, ?1)`, now.UnixMilli())
		r.start()
		r.want(3, `SELECT count(*) FROM signal WHERE counted_at = ?`, now.UnixMilli())
		slices.Sort(asked.items)
		if want := []string{"fresh.com", "never.com"}; !slices.Equal(asked.all(), want) {
			t.Fatalf("asked = %q, want %q", asked.all(), want)
		}
		up.Store(true)
		time.Sleep(rateAgainEvery)
		synctest.Wait()
		r.want(1, `SELECT count(*) FROM signal WHERE verdict = 'likely_harmless' AND damped = 0 AND subject = 'fresh.com'`)
		r.want(1, `SELECT count(*) FROM signal WHERE verdict IS NOT NULL`)
		// The worker goes on.
		r.record(query(1, "new.com", time.Now()))
		r.want(1, `SELECT count(*) FROM signal WHERE damped = 1 AND subject = 'new.com'`)
	})
}

// The model has only so many calls a day.
func TestVerdict_givesUp(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		start := time.Now()
		var minutes notes[int] // of the calls about never.com
		r.opt.Verdict = func(_ context.Context, in VerdictInput) (string, error) {
			if in.Subject == "good.com" {
				return store.VerdictUnclear, nil
			}
			if in.Subject == "never.com" {
				minutes.add(int(time.Since(start).Minutes()))
			}
			return "", errors.New("no")
		}
		r.start()
		r.record(query(1, "never.com", start), query(2, "neither.com", start))
		time.Sleep(5 * day)
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, counted_at) VALUES
			(1, 'beacon', 'good.com', 'open', ?1, ?1, ?1)`, time.Now().UnixMilli())
		time.Sleep(rateAgainEvery)
		synctest.Wait()
		r.want(1, `SELECT count(*) FROM signal WHERE verdict = 'unclear'`) // it does look for them all the while
		if want := []int{0, 10, 70, 430, 1870}; !slices.Equal(minutes.all(), want) {
			t.Errorf("asked after minutes %v, want %v", minutes.all(), want)
		}
	})
}

func TestTries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tried := tries{}
		for id := range int64(maxTried + 1) {
			tried.failed(id, rateAgainAfter)
		}
		time.Sleep(rateAgainAfter[0])
		if len(tried) != maxTried || !tried.due(0) || tried.due(maxTried) {
			t.Errorf("%d remembered, due: %v and %v", len(tried), tried.due(0), tried.due(maxTried))
		}
		tried.keep([]int64{1, maxTried})
		if _, ok := tried[1]; len(tried) != 1 || !ok || !tried.due(maxTried) {
			t.Errorf("kept %v", tried)
		}
	})
}

func TestVerdict_ofAnIncidentAfterAnOutage(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.opt.Registered = nil
		var up atomic.Bool
		r.opt.Verdict = func(context.Context, VerdictInput) (string, error) {
			if !up.Load() {
				return "", errors.New("no")
			}
			return store.VerdictLikelyHarmless, nil
		}
		now := time.Now()
		r.exec(`INSERT INTO incident (id, device_id, indicator, kind, class, state, count, first_seen, last_seen)
			VALUES (5, 2, 'behaviour', 'behaviour', 'threat', 'resolved', 1, 1, 1)`)
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, counted_at, incident_id)
			VALUES (2, 'beacon', 'old.com', 'escalated', ?1, ?1, ?1, 5)`, now.UnixMilli())
		r.start()
		r.record(query(1, "a.com", now))
		r.record(burst(1, now)...)
		r.wantSignals(1, "new_destination a.com escalated 1", "nx_burst  escalated 1")
		r.want(0, `SELECT count(*) FROM signal WHERE verdict IS NOT NULL`)
		up.Store(true)
		time.Sleep(rateAgainEvery)
		synctest.Wait()
		r.want(2, `SELECT count(*) FROM signal WHERE device_id = 1 AND verdict = 'likely_harmless' AND damped = 0`)
		r.want(1, `SELECT count(*) FROM signal WHERE device_id = 2 AND verdict IS NULL`)
	})
}

func TestVerdict_countsAtTheStart(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.opt.Registered = nil
		model := hang()
		r.opt.Verdict = model.verdict
		now := time.Now()
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen) VALUES
			(1, 'beacon', 'a.com', 'open', ?1, ?1), (1, 'lookup_data', 'a.com', 'open', ?1, ?1),
			(2, 'beacon', 'b.com', 'open', ?2, ?2), (3, 'beacon', 'c.com', 'open', ?3, ?3)`,
			now.Add(-time.Hour).UnixMilli(), now.Add(-time.Minute).UnixMilli(), now.Add(day).UnixMilli())
		r.start()
		r.wantSignals(1, "beacon a.com escalated 1", "lookup_data a.com escalated 1")
		r.want(1, `SELECT count(*) FROM signal WHERE counted_at IS NULL AND subject = 'b.com'`)
		time.Sleep(time.Minute)
		synctest.Wait()
		r.want(0, `SELECT count(*) FROM signal WHERE counted_at IS NULL`) // nor waits one from a clock set back
		// Those of the incident may have been in it before anybody looked for signals to rate.
		for len(model.asked) > 0 {
			<-model.asked
			model.reply(store.VerdictUnclear)
		}
		r.want(0, `SELECT count(*) FROM signal WHERE verdict IS NULL AND state = 'open'`)
	})
}

func TestVerdict_input(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		now := time.Now()
		registered := now.Add(-900 * day).UnixMilli()
		r.exec(`INSERT INTO domain_age (domain, registered_at, checked_at) VALUES ('new.com', ?, ?)`, registered, now.UnixMilli())
		model := hang()
		r.opt.Verdict = model.verdict
		r.opt.Vendor = func(mac string) (string, bool) { return "Acme", mac == "02:00:00:00:00:01" }
		r.exec(`UPDATE device SET mac = '02:00:00:00:00:01', kind = 'tv' WHERE id = 1`)
		want := VerdictInput{Kind: store.SignalNewDestination, Subject: "new.com", Vendor: "Acme", DeviceKind: "tv",
			Registered: time.UnixMilli(registered)}
		for i := range topDomains + 5 {
			d := fmt.Sprintf("d%02d.com", i)
			r.knows(1, now.Add(-30*day), d)
			r.exec(`UPDATE device_domain SET queries = ? WHERE domain = ?`, 100-i, d)
			if i < topDomains {
				want.TopDomains = append(want.TopDomains, d)
			}
		}
		// A name of the home network may be a device's.
		r.knows(1, now.Add(-30*day), "johns-nas.lan")
		r.exec(`UPDATE device_domain SET queries = 1000 WHERE domain = 'johns-nas.lan'`)
		r.start()
		r.record(query(1, "www.new.com", now))
		if got := waittest.Recv(t, "model asked", model.asked); fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
			t.Errorf("input = %+v\nwant %+v", got, want)
		}
		events := burst(2, now)
		for i := range events {
			events[i].Name = fmt.Sprintf("www.gone%d.com", i)
		}
		events[28].Name = "johns-phone.lan"
		r.record(events...)
		model.reply("")
		got := waittest.Recv(t, "model asked again", model.asked)
		if !slices.Equal(got.Examples, []string{"gone29.com", "gone27.com"}) || got.Vendor != "" || got.Subject != "" || !got.Registered.IsZero() {
			t.Errorf("input = %+v", got)
		}
		model.reply("")
	})
}

func TestDeviceKind(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		var asked notes[string]
		var up atomic.Bool
		r.opt.Vendor = func(string) (string, bool) { return "Acme", true }
		r.opt.DeviceKind = func(_ context.Context, in KindInput) (string, error) {
			asked.add(fmt.Sprintf("%s %v", in.Vendor, in.TopDomains))
			switch {
			case in.Vendor == "Acme":
				return store.DeviceKindTV, nil
			case up.Load():
				return store.DeviceKindPhone, nil
			}
			return "toaster", nil
		}
		now := time.Now()
		r.exec(`UPDATE device SET mac = 'x' WHERE id = 2`)
		for id := 1; id <= 3; id++ { // the third is still learning
			r.knows(id, now, fmt.Sprintf("d%d.com", id))
		}
		r.start()
		want := []string{" [d1.com]"}
		if !slices.Equal(asked.all(), want) {
			t.Errorf("asked at once = %q, want %q", asked.all(), want)
		}
		// One a minute, and the one it cannot place does not hold up the others.
		time.Sleep(5 * kindEvery)
		synctest.Wait()
		if want = append(want, "Acme [d2.com]"); !slices.Equal(asked.all(), want) {
			t.Errorf("asked = %q, want %q", asked.all(), want)
		}
		r.want(1, `SELECT count(*) FROM device WHERE kind = 'tv' AND kind_at = ?`, now.Add(kindEvery).UnixMilli())
		r.want(2, `SELECT count(*) FROM device WHERE kind = ''`)
		up.Store(true)
		time.Sleep(kindRetry)
		synctest.Wait()
		r.want(1, `SELECT count(*) FROM device WHERE id = 1 AND kind = 'phone'`)
		// Asked again a month later, not earlier.
		r.exec(`UPDATE device SET kind_at = kind_at - ?`, (29 * day).Milliseconds())
		time.Sleep(2 * kindEvery)
		synctest.Wait()
		if len(asked.all()) != 3 {
			t.Errorf("asked = %q", asked.all())
		}
		r.exec(`UPDATE device SET kind_at = kind_at - ?`, day.Milliseconds())
		time.Sleep(2 * kindEvery)
		synctest.Wait()
		if len(asked.all()) != 5 {
			t.Errorf("asked after a month = %q", asked.all())
		}
	})
}

func TestExplanation(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		var explained notes[string]
		asked, answer := make(chan ExplainInput, 100), make(chan string)
		r.opt.Verdict = says(store.VerdictUnclear)
		r.opt.Explain = func(_ context.Context, in ExplainInput) (string, error) {
			asked <- in
			if text := <-answer; text != "" {
				return text, nil
			}
			return "", errors.New("no")
		}
		r.opt.Explained = func(ctx context.Context, id int64, text string) error {
			explained.add(fmt.Sprintf("%d %s", id, text))
			_, err := r.e.write(ctx, `UPDATE incident SET explanation = ? WHERE id = ?`, text, id)
			return err
		}
		r.exec(`UPDATE device SET kind = 'tv'`)
		r.start()
		now := time.Now()
		r.record(query(1, "a.com", now))
		r.record(burst(1, now)...)
		in := waittest.Recv(t, "model asked", asked)
		if got, want := fmt.Sprintf("%+v", in), "{Vendor: DeviceKind:tv Signals:[{Kind:new_destination Subject:a.com Verdict:unclear} "+
			"{Kind:nx_burst Subject: Verdict:unclear}]}"; got != want {
			t.Errorf("input = %s\nwant %s", got, want)
		}
		r.want(1, `SELECT count(*) FROM told`) // without waiting for the text
		answer <- "It may."
		synctest.Wait()
		r.want(1, `SELECT count(*) FROM incident WHERE device_id = 1 AND explanation = 'It may.'`)

		// Another signal of it needs no new one.
		r.record(query(1, "b.com", now))
		r.want(2, `SELECT count FROM incident`)

		// After an error once more, and then not for a good while.
		r.record(query(2, "c.com", now))
		r.record(burst(2, now)...)
		waittest.Done(t, "model asked for the second", asked)
		answer <- ""
		time.Sleep(explainRetry - time.Second)
		synctest.Wait()
		if len(asked) != 0 {
			t.Error("asked again too early")
		}
		time.Sleep(time.Second + kindEvery)
		waittest.Done(t, "model asked once more", asked)
		answer <- ""
		time.Sleep(3 * explainRetry)
		synctest.Wait()
		if len(asked) != 0 || len(explained.all()) != 1 {
			t.Errorf("asked %d more times, explained %q", len(asked), explained.all())
		}
	})
}

func TestExplanation_afterAnOutage(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		start := time.Now()
		var minutes notes[int] // of the calls
		var up atomic.Bool
		r.opt.Explain = func(context.Context, ExplainInput) (string, error) {
			minutes.add(int(time.Since(start).Minutes()))
			if !up.Load() {
				return "", errors.New("no")
			}
			return "It may.", nil
		}
		r.opt.Explained = func(ctx context.Context, id int64, text string) error {
			_, err := r.e.write(ctx, `UPDATE incident SET explanation = ? WHERE id = ?`, text, id)
			return err
		}
		// None of these is asked about: a resolved one, an explained one, one of a list, one without signals.
		r.exec(`INSERT INTO incident (id, device_id, indicator, kind, class, state, count, first_seen, last_seen, explanation)
			VALUES (5, 2, 'behaviour', 'behaviour', 'threat', 'resolved', 1, 1, 1, NULL),
			(6, 2, 'behaviour', 'behaviour', 'threat', 'open', 1, 1, 1, 'Known.'),
			(7, 2, 'bad.com', 'list', 'threat', 'open', 1, 1, 1, NULL),
			(8, 3, 'behaviour', 'behaviour', 'threat', 'open', 1, 1, 1, NULL)`)
		r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, counted_at, incident_id) VALUES
			(2, 'beacon', 'e.com', 'escalated', ?1, ?1, ?1, 5), (2, 'beacon', 'f.com', 'escalated', ?1, ?1, ?1, 6),
			(2, 'beacon', 'g.com', 'escalated', ?1, ?1, ?1, 7)`, start.UnixMilli())
		r.start()
		r.record(query(1, "a.com", start))
		r.record(burst(1, start)...)
		time.Sleep(5 * day)
		synctest.Wait()
		if want := []int{0, 30, 210, 930, 2370}; !slices.Equal(minutes.all(), want) {
			t.Fatalf("asked after minutes %v, want %v", minutes.all(), want)
		}
		// A restart loses nothing: it asks at once, and later again.
		r.stop()
		r.start()
		if n := len(minutes.all()); n != 6 {
			t.Errorf("asked %d times after a restart, want 6", n)
		}
		up.Store(true)
		time.Sleep(explainRetry + kindEvery)
		synctest.Wait()
		r.want(1, `SELECT count(*) FROM incident WHERE device_id = 1 AND explanation = 'It may.'`)
		time.Sleep(2 * day)
		synctest.Wait()
		if n := len(minutes.all()); n != 7 {
			t.Errorf("asked %d times in all, want 7", n)
		}
	})
}

func TestExplanation_deviceGoneMeanwhile(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		asked, answer := make(chan struct{}, 100), make(chan string)
		var explained notes[int64]
		r.opt.Explain = func(context.Context, ExplainInput) (string, error) {
			asked <- struct{}{}
			return <-answer, nil
		}
		r.opt.Explained = func(_ context.Context, id int64, _ string) error { explained.add(id); return nil }
		r.start()
		now := time.Now()
		r.record(query(1, "a.com", now))
		r.record(burst(1, now)...)
		waittest.Done(t, "model asked", asked)
		r.exec(`DELETE FROM device WHERE id = 1`)
		r.e.Forget(1)
		answer <- "It may."
		synctest.Wait()
		if len(explained.all()) != 0 {
			t.Errorf("explained = %d", explained.all())
		}
		r.record(query(2, "b.com", now))
		r.record(burst(2, now)...)
		waittest.Done(t, "model asked for the next", asked)
		answer <- "It may."
		synctest.Wait()
		if len(explained.all()) != 1 {
			t.Errorf("explained = %d", explained.all())
		}
	})
}

// lastWeek fills the week from Monday, 27 December 1999: the bubble starts on the Saturday of it.
func (r *rig) lastWeek() {
	r.t.Helper()
	monday := time.Date(1999, 12, 27, 0, 0, 0, 0, time.UTC)
	r.exec(`INSERT INTO query_hour (hour, result, cached, count) VALUES (?1 - 3600000, 'allowed', 0, 1000),
		(?1, 'allowed', 0, 5), (?1, 'allowed', 1, 3), (?2 - 3600000, 'ad_blocked', 0, 2),
		(?1, 'threat_blocked', 0, 1), (?2, 'allowed', 0, 1000)`, monday.UnixMilli(), monday.AddDate(0, 0, 7).UnixMilli())
	in := monday.Add(30 * time.Hour).UnixMilli()
	r.exec(`INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen, resolved_at) VALUES
		(1, 'a', 'threat', 'open', 1, ?1, ?1, NULL), (1, 'b', 'threat', 'resolved', 1, ?1, ?1, ?1),
		(1, 'c', 'threat', 'resolved', 1, 1, 1, ?1)`, in)
	r.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, counted_at, damped) VALUES
		(1, 'beacon', 'a', 'dismissed', ?1, ?1, ?1, 0), (1, 'beacon', 'b', 'dismissed', ?1, ?1, ?1, 1),
		(1, 'beacon', 'c', 'dismissed', 1, 1, 1, 1)`, in)
	r.exec(`UPDATE device SET first_seen = ? WHERE id = 3`, in)
	r.exec(`DELETE FROM setting WHERE key = ?`, keyWeeklySummary)
}

const lastWeekBody = "Recorded lookups: 11\nBlocked ads: 2\nBlocked threats: 1\nIncidents: 2 opened, 2 resolved\n" +
	"Unusual signals: 2, 1 of them rated likely harmless\nNew devices: 1"

func TestSummary(t *testing.T) {
	for _, c := range []struct {
		name       string
		model      func(context.Context, SummaryFacts) (string, error)
		text, body string
	}{
		{"with a text", func(context.Context, SummaryFacts) (string, error) { return "A calm week.", nil },
			"A calm week.", lastWeekBody + "\n\nA calm week."},
		{"without a model", nil, "", lastWeekBody},
		{"failing", func(context.Context, SummaryFacts) (string, error) { return "", errors.New("no") }, "", lastWeekBody},
	} {
		t.Run(c.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, r *rig) {
				r.opt.Registered = nil
				r.opt.Summarise = c.model
				r.lastWeek()
				r.exec(`INSERT INTO summary (week, facts, created_at) VALUES (19990101, '{}', 1)`)
				r.start()
				r.want(0, `SELECT count(*) FROM summary`) // that one was too old
				toHour(8)
				toHour(7)
				if len(r.sent.all()) != 0 {
					t.Fatalf("before Monday at eight: %q", r.sent.all())
				}
				toHour(8)
				if sent := r.sent.all(); len(sent) != 1 || sent[0].title != "Last week on your network" || sent[0].body != c.body {
					t.Fatalf("messages = %q", sent)
				}
				r.want(1, `SELECT count(*) FROM summary WHERE week = 19991227 AND text = ? AND created_at = ? AND facts = ?`,
					c.text, time.Now().UnixMilli(), `{"queries":11,"adBlocked":2,"threatBlocked":1,"incidentsOpened":2,`+
						`"incidentsResolved":2,"signals":2,"dampedSignals":1,"newDevices":1}`)
				if r.woken.Load() != 1 {
					t.Errorf("woken %d times", r.woken.Load())
				}
				// Once a week, whatever happens in between.
				r.stop()
				r.start()
				s := defaultSettings()
				s.DigestHour = 9
				r.must(r.e.SetSettings(t.Context(), s))
				time.Sleep(6 * day)
				synctest.Wait()
				r.want(1, `SELECT count(*) FROM summary`)
				time.Sleep(day)
				synctest.Wait()
				toHour(9)
				r.want(2, `SELECT count(*) FROM summary`)
				r.want(20000103, `SELECT max(week) FROM summary`)
				r.want(2, `SELECT count(*) FROM told WHERE title = 'Last week on your network'`)
			})
		})
	}
}

func TestSummary_switchedOff(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.opt.Summarise = func(context.Context, SummaryFacts) (string, error) {
			t.Error("the model was asked")
			return "", nil
		}
		r.lastWeek()
		r.exec(`INSERT INTO setting (key, value) VALUES (?, 'false')`, keyWeeklySummary)
		r.start()
		toHour(8)
		toHour(8)
		r.want(20000103, `SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?`, keySummaryWeek)
		// Switched on later, it waits for the next Monday.
		r.must(r.e.SetSettings(t.Context(), defaultSettings()))
		synctest.Wait()
		r.want(0, `SELECT count(*) FROM summary`)
		if len(r.sent.all()) != 0 {
			t.Errorf("messages = %q", r.sent.all())
		}
	})
}

func TestSummary_failedWrite(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.lastWeek()
		r.start()
		r.exec(`CREATE TRIGGER broken BEFORE INSERT ON setting WHEN NEW.key = '` + keySummaryWeek + `'
			BEGIN SELECT RAISE(ABORT, 'no'); END`)
		toHour(8)
		toHour(8)
		if len(r.sent.all()) != 1 {
			t.Fatalf("messages = %q", r.sent.all())
		}
		r.want(0, `SELECT (SELECT count(*) FROM told) + (SELECT count(*) FROM summary)`)
		r.exec(`DROP TRIGGER broken`)
		time.Sleep(digestRetry)
		synctest.Wait()
		r.want(1, `SELECT count(*) FROM told`)
		r.want(1, `SELECT count(*) FROM summary`)
	})
}

func TestSummary_nothingRecorded(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.exec(`DELETE FROM setting WHERE key = ?`, keyWeeklySummary)
		r.start()
		toHour(8)
		toHour(8)
		r.want(20000103, `SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?`, keySummaryWeek)
		if len(r.sent.all()) != 0 {
			t.Errorf("messages = %q", r.sent.all())
		}
	})
}

func TestShutdownWorksTheQueue(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		entered, release := make(chan struct{}, 100), make(chan struct{})
		r.opt.Device = func(context.Context, netip.Addr, time.Time) (int64, error) {
			entered <- struct{}{}
			<-release
			return 1, nil
		}
		r.start()
		for _, ev := range burst(1, time.Now()) {
			r.e.Record(ev)
		}
		r.e.Record(query(1, "a.com", time.Now()))
		waittest.Done(t, "worker blocked", entered)
		go func() { close(release) }()
		r.stop()
		r.want(1, `SELECT count(*) FROM signal WHERE kind = 'nx_burst'`)
		r.want(1, `SELECT count(*) FROM device_domain`)
	})
}

func TestSettings_restore(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.start()
		r.must(r.e.SetSettings(t.Context(), Settings{Low, 9, true, true})) // in memory from now on
		want := Settings{High, 13, false, false}
		s, err := CheckBackup(NewBackup(want))
		r.must(err)
		tx, err := r.db.BeginTx(t.Context(), nil)
		r.must(err)
		r.must(r.e.RestoreTx(t.Context(), tx, s))
		r.must(tx.Commit())
		r.e.AfterRestore()
		synctest.Wait()
		if got, err := r.e.current(t.Context()); err != nil || got != want {
			t.Errorf("in force = %+v, %v, want %+v", got, err, want)
		}
	})
	for _, b := range []Backup{
		{}, NewBackup(Settings{"max", 8, true, true}), NewBackup(Settings{Normal, 24, true, true}),
	} {
		if _, err := CheckBackup(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: error = %v, want ErrInvalid", b, err)
		}
	}
}

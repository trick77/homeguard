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

	// What the fakes were told and asked.
	opened, sent notes[message]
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
		r := &rig{t: t, db: st.DB, queued: 1, registered: map[string]time.Time{}}
		r.opt = Options{
			DB: st.DB, Log: slog.New(slog.DiscardHandler), Location: time.UTC, Local: []string{"Home.Example."},
			Device: func(_ context.Context, ip netip.Addr, _ time.Time) (int64, error) { return int64(ip.As4()[3]), nil },
			OpenIncident: func(ctx context.Context, id int64, title, body string, at time.Time) (int64, bool, error) {
				r.opened.add(message{id, title, body})
				queued, err := r.answer()
				if err != nil {
					return 0, false, err
				}
				// Also proof that the engine does not hold its lock here. Without it, a write of the engine could wait in
				// SQLite's busy handler, on the bubble's clock, which stands still while another goroutine waits for mu.
				r.e.mu.Lock()
				defer r.e.mu.Unlock()
				var incident int64
				err = r.db.QueryRowContext(ctx, `INSERT INTO incident
					(device_id, indicator, kind, class, state, count, first_seen, last_seen)
					VALUES (?1, 'behaviour', 'behaviour', 'threat', 'open', 1, ?2, ?2)
					ON CONFLICT (device_id, indicator) WHERE state = 'open' DO UPDATE SET count = count + 1,
					last_seen = max(last_seen, excluded.last_seen) RETURNING id`,
					id, at.UnixMilli()).Scan(&incident)
				return incident, queued > 0, err
			},
			Digest: func(_ context.Context, title, body string) (int, error) {
				r.sent.add(message{0, title, body})
				return r.answer()
			},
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
		r.exec(`INSERT INTO setting (key, value) VALUES (?, '1')`, keyBackfilled)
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
			"beacon c2.com open 1", "Asked for c2.com 13 times within 2 hours, regularly every 10 minutes."},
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
		{store.SignalBeacon, `{"count":30,"interval_s":60,"span_s":3600}`, "Asked for a.example 30 times within 1 hour, regularly every minute."},
		{store.SignalBeacon, `{"count":300,"interval_s":45,"span_s":7000}`, "Asked for a.example 300 times within 2 hours, regularly every 45 seconds."},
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
				r.must(r.e.SetSettings(t.Context(), Settings{level, 8, true}))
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
		time.Sleep(askAgainAfter - requeueEvery)
		synctest.Wait()
		if len(r.names.all()) != 1 {
			t.Errorf("asked within a day: %q", r.names.all())
		}
		up.Store(true)
		time.Sleep(2 * requeueEvery)
		synctest.Wait()
		// Together, although more than a day apart.
		r.wantSignals(1, "new_destination young.com escalated 1", "young_destination young.com escalated 1")
		time.Sleep(2 * requeueEvery)
		synctest.Wait()
		if len(r.names.all()) != 2 {
			t.Errorf("asked = %q", r.names.all())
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
		r.exec(`WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
			INSERT INTO domain_age (domain, checked_at) SELECT 'd' || i, ? FROM n`, asksPerDay, time.Now().UnixMilli())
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
		r.exec(`WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
			INSERT INTO domain_age (domain, checked_at) SELECT 'd' || i, ? FROM n`, asksPerDay-1, time.Now().UnixMilli())
		r.start()
		r.record(query(1, "a.com", time.Now()), query(1, "b.com", time.Now()))
		time.Sleep(2 * askEvery)
		synctest.Wait()
		if !slices.Equal(r.names.all(), []string{"a.com"}) {
			t.Errorf("asked = %q", r.names.all())
		}
		r.want(1, `SELECT count(*) FROM domain_age WHERE domain = 'a.com' AND registered_at IS NULL AND error = 'no answer'`)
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
	inBubble(t, func(_ *testing.T, r *rig) {
		r.opt.Registered = nil
		now := time.Now()
		r.start()
		r.exec(`CREATE TRIGGER broken BEFORE UPDATE ON signal WHEN NEW.state = 'escalated' BEGIN SELECT RAISE(ABORT, 'no'); END`)
		r.record(query(1, "a.com", now))
		r.record(burst(1, now)...)
		r.want(1, `SELECT count(*) FROM incident`)
		r.wantSignals(1, "new_destination a.com open 1", "nx_burst  open 1")
		r.exec(`DROP TRIGGER broken`)
		r.record(query(1, "b.com", now))
		r.wantSignals(1, "new_destination a.com escalated 1", "nx_burst  escalated 1", "new_destination b.com escalated 1")
		r.want(3, `SELECT count(*) FROM signal WHERE incident_id = (SELECT id FROM incident)`)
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

func TestDigest_failedMark(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		r.record(query(1, "a.com", time.Now()))
		r.exec(`CREATE TRIGGER broken BEFORE UPDATE ON setting BEGIN SELECT RAISE(ABORT, 'no'); END`)
		toHour(8)
		told := time.Now()
		if len(r.sent.all()) != 1 {
			t.Fatalf("digests = %q", r.sent.all())
		}
		r.want(0, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL`)

		// Nothing new is told before that is stored, the next day neither.
		r.record(query(1, "b.com", time.Now()))
		toHour(8)
		time.Sleep(digestRetry)
		synctest.Wait()
		if len(r.sent.all()) != 1 {
			t.Fatalf("digests = %q", r.sent.all())
		}
		r.exec(`DROP TRIGGER broken`)
		time.Sleep(digestRetry)
		synctest.Wait()
		r.want(told.UnixMilli(), `SELECT digested_at FROM signal WHERE subject = 'a.com'`)
		sent := r.sent.all()
		if len(sent) != 2 || sent[1].title != "1 unusual thing on your network" || !strings.HasPrefix(sent[1].body, "device 1: Asked for b") {
			t.Errorf("digests = %q", sent)
		}
		r.want(2, `SELECT count(*) FROM signal WHERE digested_at IS NOT NULL`)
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

func TestSettings(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.opt.Registered = nil
		r.start()
		if s, err := r.e.Settings(t.Context()); err != nil || s != (Settings{Normal, 8, true}) {
			t.Errorf("defaults = %v, %v", s, err)
		}
		for _, s := range []Settings{{"max", 8, true}, {Normal, 24, true}, {Normal, -1, true}} {
			if err := r.e.SetSettings(t.Context(), s); !errors.Is(err, ErrInvalid) {
				t.Errorf("%v: %v", s, err)
			}
		}
		r.record(burst(1, time.Now())[:15]...)
		r.wantSignals(1)
		high := Settings{High, 0, false}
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

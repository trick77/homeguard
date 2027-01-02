package incident

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"
	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/store"
)

const (
	urlA = "ntfy://alice:s3cr3tpass@ntfy.example/topic-aaaa"
	urlB = "ntfy://ntfy.example/bbb"
)

var (
	t0      = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	laptop4 = netip.MustParseAddr("192.0.2.1")
	laptop6 = netip.MustParseAddr("2001:db8::1")
	tv      = netip.MustParseAddr("192.0.2.2")
	// laptop is device 1 under both its addresses.
	devices = map[netip.Addr]int64{laptop4: 1, laptop6: 1, tv: 2}
)

type message struct {
	url string
	notify.Message
}

// fixture is a tracker on a real database with a clock that only moves by hand and channels that only remember.
type fixture struct {
	*Tracker
	t   *testing.T
	st  *store.Store
	dir string
	log *bytes.Buffer // read it only without Run

	mu           sync.Mutex
	now          time.Time
	sent         []message
	attempts     map[string]int
	fail         map[string]error
	onSend       func()
	rulesChanged int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir(), log: &bytes.Buffer{}, now: t0,
		attempts: map[string]int{}, fail: map[string]error{}}
	st, err := store.Open(t.Context(), filepath.Join(f.dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f.st = st
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (1, 'laptop', 1, 1), (2, '', 1, 1)`)
	f.Tracker = f.tracker(bytes.Repeat([]byte{7}, 32))
	return f
}

func (f *fixture) tracker(key []byte) *Tracker {
	f.t.Helper()
	tr, err := New(Options{
		DB:  f.st.DB,
		Log: slog.New(slog.NewTextHandler(f.log, nil)),
		Device: func(_ context.Context, ip netip.Addr, _ time.Time) (int64, error) {
			id, ok := devices[ip]
			if !ok {
				return 0, errors.New("unknown address")
			}
			return id, nil
		},
		Key: key,
		Send: func(_ context.Context, url string, m notify.Message) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.attempts[url]++
			if f.onSend != nil {
				f.onSend()
			}
			if err := f.fail[url]; err != nil {
				return err
			}
			f.sent = append(f.sent, message{url, m})
			return nil
		},
		RulesChanged: func() { f.rulesChanged++ },
		Now: func() time.Time {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.now
		},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	tr.pauses = []time.Duration{0, 0}
	return tr
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.st.DB.ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
}

func (f *fixture) count(want int, query string, args ...any) {
	f.t.Helper()
	var got int
	if err := f.st.DB.QueryRowContext(f.t.Context(), query, args...).Scan(&got); err != nil || got != want {
		f.t.Errorf("%s %v = %d, %v, want %d", query, args, got, err, want)
	}
}

func (f *fixture) ok(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) channel(name, url string) Channel {
	f.t.Helper()
	c, err := f.AddChannel(f.t.Context(), name, url)
	f.ok(err)
	return c
}

// process does what Run does with the events recorded so far.
func (f *fixture) process() {
	f.t.Helper()
	for len(f.queue) > 0 {
		f.ok(f.handle(f.t.Context(), <-f.queue, f.now))
	}
}

// deliver sends all that is due.
func (f *fixture) deliver() {
	f.t.Helper()
	for {
		more, err := f.deliverNext(f.t.Context(), f.now)
		f.ok(err)
		if !more {
			return
		}
	}
}

func (f *fixture) hit(client netip.Addr, rule string) {
	f.t.Helper()
	f.Record(threat(client, rule, f.now))
	f.process()
	f.deliver()
}

func threat(client netip.Addr, rule string, at time.Time) event.Event {
	return event.Event{Time: at, Client: client, Name: "www." + rule, Rule: rule, ListID: 3, Result: event.ThreatBlocked}
}

func (f *fixture) sentTo(url string) int {
	n := 0
	for _, m := range f.sent {
		if m.url == url {
			n++
		}
	}
	return n
}

func (f *fixture) wantSent(a, b int) {
	f.t.Helper()
	if gotA, gotB := f.sentTo(urlA), f.sentTo(urlB); gotA != a || gotB != b {
		f.t.Errorf("sent %d and %d messages, want %d and %d", gotA, gotB, a, b)
	}
}

func TestNewRefusesKey(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := New(Options{Key: make([]byte, n)}); err == nil {
			t.Errorf("took a key of %d bytes", n)
		}
	}
}

func TestThreatNotifiesEveryChannelOnce(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.channel("b", urlB)
	off := f.channel("off", "ntfy://ntfy.example/switched-off")
	f.ok(f.SetChannelEnabled(t.Context(), off.ID, false))
	f.hit(laptop4, "bad.example")
	f.deliver()
	f.wantSent(1, 1)
	if len(f.sent) != 2 {
		t.Fatalf("sent %d messages, want 2", len(f.sent))
	}
	m := f.sent[0]
	if m.Title != "Threat blocked on laptop" || m.Severity != notify.High ||
		!strings.Contains(m.Body, "laptop") || !strings.Contains(m.Body, notify.Plain("www.bad.example", 100)) {
		t.Errorf("message = %+v", m)
	}
	f.count(1, `SELECT count(*) FROM incident WHERE device_id = 1 AND indicator = 'bad.example' AND list_id = 3
		AND class = 'threat' AND state = 'open' AND count = 1 AND notified_at = ?`, t0.UnixMilli())
	f.count(2, `SELECT count(*) FROM delivery WHERE state = 'sent' AND attempts = 1 AND sent_at = ?`, t0.UnixMilli())

	// A device without a name goes by its address, an event without a rule by the asked name.
	f.Record(event.Event{Client: tv, Name: "worse.example", Result: event.ThreatBlocked})
	f.process()
	f.deliver()
	if m := f.sent[len(f.sent)-1]; m.Title != "Threat blocked on 192.0.2.2" {
		t.Errorf("title = %q", m.Title)
	}
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'worse.example' AND list_id IS NULL AND first_seen = ?`,
		t0.UnixMilli())
}

func TestAdsAreIgnored(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	ad := threat(laptop4, "ads.example", t0)
	ad.Result = event.Blocked
	f.Record(ad)
	ad.Result = event.Allowed
	f.Record(ad)
	ad.Passed = event.Blocked
	f.Record(ad)
	f.hit(laptop4, "bad.example") // queued behind them: once it is through, they would be too
	f.count(1, `SELECT count(*) FROM incident`)
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'bad.example'`)
	f.wantSent(1, 0)
}

func TestThreatWhilePaused(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	paused := func() {
		t.Helper()
		e := threat(laptop4, "bad.example", f.now)
		e.Result, e.Passed = event.Allowed, event.ThreatBlocked
		f.Record(e)
		f.process()
		f.deliver()
	}
	want := func(sent int, title, body string) {
		t.Helper()
		f.wantSent(sent, 0)
		if len(f.sent) != sent {
			t.FailNow()
		}
		if m := f.sent[sent-1]; m.Title != title || !strings.HasSuffix(m.Body, body) || m.Severity != notify.High ||
			!strings.Contains(m.Body, notify.Plain("www.bad.example", 100)) {
			t.Errorf("message = %+v", m)
		}
	}
	const (
		blocked    = " The name is on a threat list and was blocked."
		notBlocked = " The name is on a threat list. It was not blocked: blocking was paused."
	)
	paused()
	want(1, "Threat not blocked on laptop", notBlocked)
	f.count(1, `SELECT count(*) FROM incident WHERE device_id = 1 AND indicator = 'bad.example' AND list_id = 3
		AND kind = 'list' AND class = 'threat' AND state = 'open' AND count = 1`)

	// A repeat counts on the same incident, its message tells what became of the repeat.
	f.now = t0.Add(renotifyAfter)
	f.hit(laptop4, "bad.example")
	want(2, "Threat blocked on laptop", blocked)
	f.now = t0.Add(2 * renotifyAfter)
	paused()
	want(3, "Threat not blocked on laptop", notBlocked)
	f.count(1, `SELECT count(*) FROM incident`)
	f.count(1, `SELECT count(*) FROM incident WHERE count = 3`)
}

// "Blocked" is no news about a hit that passes, "not blocked" covers whatever follows it.
func TestPassedAfterABlockedNotification(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	at := func(d time.Duration, passed bool, sent int) {
		t.Helper()
		f.now = t0.Add(d)
		e := threat(laptop4, "bad.example", f.now)
		if passed {
			e.Result, e.Passed = event.Allowed, event.ThreatBlocked
		}
		f.Record(e)
		f.process()
		f.deliver()
		f.wantSent(sent, 0)
		title := "Threat blocked on laptop"
		if sent == 2 {
			title = "Threat not blocked on laptop"
		}
		if got := f.sent[len(f.sent)-1].Title; got != title {
			t.Errorf("after %s: last message = %q, want %q", d, got, title)
		}
	}
	at(0, false, 1)
	f.count(1, `SELECT count(*) FROM incident WHERE passed_at IS NULL AND notified_passed = 0`)
	at(time.Minute, true, 2)
	at(2*time.Minute, true, 2)
	at(3*time.Minute, false, 2)
	f.count(1, `SELECT count(*) FROM incident WHERE count = 4 AND notified_passed = 1 AND passed_at = ?`,
		t0.Add(2*time.Minute).UnixMilli())
	at(4*time.Minute, true, 2) // the last message still is "not blocked"
	at(time.Minute+renotifyAfter, false, 3)

	// Also when the incident that was told about is resolved.
	f.exec(`UPDATE incident SET state = 'resolved'`)
	f.now = f.now.Add(time.Minute)
	e := threat(laptop4, "bad.example", f.now)
	e.Result, e.Passed = event.Allowed, event.ThreatBlocked
	f.Record(e)
	f.process()
	f.deliver()
	f.wantSent(4, 0)
	f.count(2, `SELECT count(*) FROM incident`)
	f.count(1, `SELECT count(*) FROM incident WHERE state = 'open' AND passed_at = ?`, f.now.UnixMilli())
}

func TestRepeatsAndRenotify(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.now = t0.Add(renotifyAfter - time.Minute)
	f.hit(laptop6, "bad.example") // the same device under another address
	f.count(1, `SELECT count(*) FROM incident`)
	f.count(1, `SELECT count(*) FROM incident WHERE count = 2 AND first_seen = ? AND last_seen = ?`,
		t0.UnixMilli(), f.now.UnixMilli())
	f.wantSent(1, 0)
	f.now = t0.Add(renotifyAfter)
	f.hit(laptop4, "bad.example")
	f.count(1, `SELECT count(*) FROM incident WHERE count = 3 AND notified_at = ?`, f.now.UnixMilli())
	f.wantSent(2, 0)
}

func TestFailingChannelIsRetriedAlone(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	b := f.channel("b", urlB)
	f.fail[urlB] = errors.New("POST " + urlB + "\nserver said bbb is gone")
	f.hit(laptop4, "bad.example")
	f.wantSent(1, 0)
	if strings.Contains(f.log.String(), "bbb") {
		t.Errorf("the log quotes the URL: %s", f.log)
	}
	f.count(0, `SELECT count(*) FROM delivery WHERE error LIKE '%bbb%'`)
	f.count(1, `SELECT count(*) FROM channel WHERE id = ? AND last_result = 'failed' AND last_error LIKE '%is gone'
		AND last_error NOT LIKE '%bbb%'`, b.ID)

	f.deliver() // not due yet
	if f.attempts[urlB] != 1 {
		t.Errorf("%d attempts before the backoff, want 1", f.attempts[urlB])
	}
	f.now = t0.Add(time.Minute)
	delete(f.fail, urlB)
	f.deliver()
	f.wantSent(1, 1)
	f.count(1, `SELECT count(*) FROM delivery WHERE channel_id = ? AND state = 'sent' AND attempts = 2`, b.ID)
	f.count(1, `SELECT count(*) FROM channel WHERE id = ? AND last_result = 'ok' AND last_error = '' AND last_at = ?`,
		b.ID, f.now.UnixMilli())
	f.now = t0.Add(48 * time.Hour)
	f.deliver()
	f.wantSent(1, 1)
}

func TestBackoffAndGivingUp(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.fail[urlA] = errors.New("down")
	f.hit(laptop4, "bad.example")
	var waits []time.Duration
	for range 100 {
		wait, err := f.untilNext(t.Context(), f.now)
		f.ok(err)
		if wait > pollInterval {
			t.Fatalf("wait %s is over %s", wait, pollInterval)
		}
		var next int64
		if f.st.DB.QueryRowContext(t.Context(), `SELECT next_at FROM delivery WHERE state = 'pending'`).Scan(&next) != nil {
			break
		}
		waits = append(waits, time.UnixMilli(next).Sub(f.now))
		f.now = time.UnixMilli(next)
		f.deliver()
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}
	for i := range want {
		want[i] *= time.Minute
	}
	if len(waits) < len(want) || !slices.Equal(waits[:len(want)], want) {
		t.Errorf("waits = %v, want them to start with %v", waits, want)
	}
	f.count(1, `SELECT count(*) FROM delivery WHERE state = 'failed' AND error = 'down'`)
	if age := f.now.Sub(t0); age < giveUpAfter || age > giveUpAfter+maxBackoff {
		t.Errorf("gave up after %s", age)
	}
	n := f.attempts[urlA]
	f.now = f.now.Add(48 * time.Hour)
	f.deliver()
	if f.attempts[urlA] != n {
		t.Error("tried again after giving up")
	}
}

// A sent message whose outcome could not be written is noted later, not sent again.
func TestUnsavedOutcomeIsNotResent(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.exec(`CREATE TRIGGER broken BEFORE UPDATE ON delivery BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	f.Record(threat(laptop4, "bad.example", t0))
	f.process()
	for range 2 {
		if _, err := f.deliverNext(t.Context(), f.now); err == nil {
			t.Fatal("the failed write went unnoticed")
		}
	}
	f.exec(`DROP TRIGGER broken`)
	f.deliver()
	f.wantSent(1, 0)
	f.count(1, `SELECT count(*) FROM delivery WHERE state = 'sent'`)
}

func TestShutdownDuringSend(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.Record(threat(laptop4, "bad.example", t0))
	f.process()
	ctx, cancel := context.WithCancel(t.Context())
	f.onSend = cancel
	f.fail[urlA] = context.Canceled
	if _, err := f.deliverNext(ctx, f.now); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	f.count(1, `SELECT count(*) FROM delivery WHERE state = 'pending' AND attempts = 0`)
	// The other way round: it went out just as the shutdown began.
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	f.onSend = cancel
	delete(f.fail, urlA)
	if _, err := f.deliverNext(ctx, f.now); err != nil {
		t.Fatal(err)
	}
	f.count(1, `SELECT count(*) FROM delivery WHERE state = 'sent'`)
}

func TestMute(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.ok(f.Mute(t.Context(), 1, time.Hour))
	f.hit(laptop4, "bad.example")
	f.hit(tv, "bad.example")
	f.count(1, `SELECT count(*) FROM incident WHERE device_id = 1 AND count = 1 AND notified_at IS NULL`)
	f.wantSent(1, 0) // the other device's
	f.ok(f.Mute(t.Context(), 1, 0))
	f.hit(laptop4, "bad.example")
	f.wantSent(2, 0)
	if err := f.Mute(t.Context(), 99, time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown device: %v", err)
	}
}

func TestMuteExpires(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.ok(f.Mute(t.Context(), 1, time.Hour))
	f.hit(laptop4, "bad.example")
	f.wantSent(0, 0)
	f.now = t0.Add(time.Hour)
	f.hit(laptop4, "bad.example")
	f.wantSent(1, 0)
}

func TestNoChannel(t *testing.T) {
	f := newFixture(t)
	f.hit(laptop4, "bad.example")
	f.count(1, `SELECT count(*) FROM incident WHERE notified_at IS NULL`)
	f.count(0, `SELECT count(*) FROM delivery`)
	f.channel("a", urlA)
	f.deliver()
	f.wantSent(0, 0)
}

func TestAllow(t *testing.T) {
	f := newFixture(t)
	f.hit(laptop4, "bad.example")
	f.hit(tv, "bad.example")
	f.hit(tv, "worse.example")
	f.exec(`INSERT INTO rule (domain, action) VALUES ('bad.example', 'block')`)
	f.ok(f.Allow(t.Context(), 1))
	f.count(1, `SELECT count(*) FROM rule WHERE domain = 'bad.example' AND action = 'allow'`)
	f.count(2, `SELECT count(*) FROM incident WHERE indicator = 'bad.example' AND state = 'resolved' AND resolved_at = ?`,
		t0.UnixMilli())
	f.count(1, `SELECT count(*) FROM incident WHERE state = 'open'`)
	if f.rulesChanged != 1 {
		t.Errorf("RulesChanged called %d times, want 1", f.rulesChanged)
	}
	f.hit(tv, "bad.example") // was still queued when the rule came
	f.count(1, `SELECT count(*) FROM incident WHERE state = 'open'`)
	if err := f.Allow(t.Context(), 99); !errors.Is(err, ErrNotFound) || f.rulesChanged != 1 {
		t.Errorf("unknown incident: %v, RulesChanged called %d times", err, f.rulesChanged)
	}
}

// A policy's own allow domain counts for its devices alone.
func TestAllowedByThePolicy(t *testing.T) {
	f := newFixture(t)
	f.hit(laptop4, "bad.example")
	f.exec(`INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
	f.exec(`UPDATE device SET policy_id = 2 WHERE id = 2`)
	f.exec(`INSERT INTO rule (policy_id, domain, action) VALUES (2, 'bad.example', 'allow'), (1, 'worse.example', 'allow'),
		(2, 'worst.example', 'block')`)
	for _, name := range []string{"bad.example", "worse.example", "worst.example"} {
		f.hit(laptop4, name) // in the default policy
		f.hit(tv, name)
	}
	f.count(2, `SELECT count FROM incident WHERE device_id = 1 AND indicator = 'bad.example' AND state = 'open'`)
	f.count(0, `SELECT count(*) FROM incident WHERE device_id = 2 AND indicator = 'bad.example'`)
	f.count(0, `SELECT count(*) FROM incident WHERE device_id = 1 AND indicator = 'worse.example'`)
	f.count(1, `SELECT count(*) FROM incident WHERE device_id = 2 AND indicator = 'worse.example'`)
	f.count(2, `SELECT count(*) FROM incident WHERE indicator = 'worst.example'`)

	// The owner's word on the incident counts for every policy, beside the one's own.
	f.ok(f.Allow(t.Context(), 1))
	f.count(1, `SELECT count(*) FROM rule WHERE domain = 'bad.example' AND policy_id IS NULL AND action = 'allow'`)
	f.count(2, `SELECT count(*) FROM rule WHERE domain = 'bad.example'`)
	f.exec(`DELETE FROM rule WHERE policy_id IS NOT NULL`)
	f.hit(laptop4, "bad.example")
	f.hit(tv, "bad.example")
	f.count(0, `SELECT count(*) FROM incident WHERE indicator = 'bad.example' AND state = 'open'`)
}

func TestNameAllowed(t *testing.T) {
	const open = `SELECT count(*) FROM incident WHERE state = 'open' AND device_id = ? AND indicator = ?`
	for _, tc := range []struct {
		name, rules string // policy, domain, action
		laptop, tv  int    // open about bad.example
		below       int    // open about a.bad.example on the TV
	}{
		{"every policy", `(NULL, 'bad.example', 'allow')`, 0, 0, 0},
		{"one policy", `(2, 'bad.example', 'allow')`, 1, 0, 0},
		{"the default policy", `(1, 'bad.example', 'allow')`, 0, 1, 1},
		{"against the policy's block", `(NULL, 'bad.example', 'allow'), (2, 'bad.example', 'block')`, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.exec(`INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
			f.exec(`UPDATE device SET policy_id = 2 WHERE id = 2`)
			for _, rule := range []string{"bad.example", "a.bad.example", "notbad.example", "example"} {
				f.hit(laptop4, rule)
				f.hit(tv, rule)
			}
			f.exec(`INSERT INTO rule (policy_id, domain, action) VALUES ` + tc.rules)
			f.ok(f.NameAllowed(t.Context(), "bad.example"))
			for range 2 {
				f.count(tc.laptop, open, 1, "bad.example")
				f.count(tc.laptop, open, 1, "a.bad.example")
				f.count(tc.tv, open, 2, "bad.example")
				f.count(tc.below, open, 2, "a.bad.example")
				for _, other := range []string{"notbad.example", "example"} {
					f.count(1, open, 1, other)
					f.count(1, open, 2, other)
				}
				// Still queued when the rule came.
				for _, rule := range []string{"bad.example", "a.bad.example"} {
					f.hit(laptop4, rule)
					f.hit(tv, rule)
				}
			}
		})
	}
}

// The list has the domain above the allowed name.
func TestAllowedBelowTheIndicator(t *testing.T) {
	f := newFixture(t)
	f.exec(`INSERT INTO rule (domain, action) VALUES ('www.bad.example', 'allow'), ('my_x.example', 'allow')`)
	f.hit(laptop4, "bad.example") // asked for www.bad.example
	f.count(0, `SELECT count(*) FROM incident`)
	for _, name := range []string{"bad.example", "other.bad.example", "xwww.bad.example"} {
		f.Record(event.Event{Client: laptop4, Name: name, Rule: "bad.example", Result: event.ThreatBlocked})
	}
	f.hit(laptop4, "myxx.example") // the underscore is no wildcard
	// The owner's rewrite leads to a listed name: allowing the first says nothing about the second.
	f.Record(event.Event{Client: laptop4, Name: "www.bad.example", Rule: "worse.example", Result: event.ThreatBlocked})
	f.process()
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'bad.example' AND count = 3`)
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'myxx.example'`)
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'worse.example'`)
}

func TestResolve(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.ok(f.Resolve(t.Context(), 1))
	f.now = t0.Add(time.Hour)
	f.ok(f.Resolve(t.Context(), 1))
	f.count(1, `SELECT count(*) FROM incident WHERE state = 'resolved' AND resolved_at = ?`, t0.UnixMilli())
	f.hit(laptop4, "bad.example")
	f.count(1, `SELECT count(*) FROM incident WHERE state = 'open' AND count = 1`)
	f.count(2, `SELECT count(*) FROM incident`)
	f.wantSent(1, 0) // the resolved one was notified an hour ago
	f.now = t0.Add(renotifyAfter)
	f.hit(laptop4, "bad.example")
	f.wantSent(2, 0)
	if err := f.Resolve(t.Context(), 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown incident: %v", err)
	}
}

// The channel is down while the owner deals with an incident: once it is back, only the others' messages come.
func TestDealtWithIsNotDelivered(t *testing.T) {
	for _, tc := range []struct {
		name    string
		act     func(*fixture) error
		dropped int
		why     string
	}{
		{"resolve", func(f *fixture) error { return f.Resolve(f.t.Context(), 1) }, 1, "incident resolved"},
		{"allow", func(f *fixture) error { return f.Allow(f.t.Context(), 1) }, 2, "name allowed"}, // on both devices
		{"allow rule", func(f *fixture) error {
			f.exec(`INSERT OR IGNORE INTO rule (domain, action) VALUES ('bad.example', 'allow')`)
			return f.NameAllowed(f.t.Context(), "bad.example")
		}, 2, "name allowed"},
		{"mute", func(f *fixture) error { return f.Mute(f.t.Context(), 1, time.Hour) }, 2, "device muted"},
		{"unmute", func(f *fixture) error { return f.Mute(f.t.Context(), 1, 0) }, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.channel("a", urlA)
			f.fail[urlA] = errors.New("down")
			f.hit(laptop4, "bad.example") // incident 1
			f.hit(tv, "bad.example")
			f.now = t0.Add(bundleWindow) // or the next ones are held
			f.hit(laptop4, "worse.example")
			f.hit(tv, "worse.example")
			f.count(4, `SELECT count(*) FROM delivery WHERE state = 'pending'`)

			f.ok(tc.act(f))
			f.count(tc.dropped, `SELECT count(*) FROM delivery WHERE state = 'failed' AND error = ?`, tc.why)
			delete(f.fail, urlA)
			f.now = f.now.Add(maxBackoff)
			f.deliver()
			f.wantSent(4-tc.dropped, 0)
			f.ok(tc.act(f)) // again: what was sent stays sent
			f.count(4-tc.dropped, `SELECT count(*) FROM delivery WHERE state = 'sent'`)
		})
	}
}

// passedHit is hit for a threat that a pause let through.
func (f *fixture) passedHit(client netip.Addr, rule string) {
	f.t.Helper()
	e := threat(client, rule, f.now)
	e.Result, e.Passed = event.Allowed, event.ThreatBlocked
	f.Record(e)
	f.process()
	f.deliver()
}

// flushAt sets the clock to t0 + after, flushes and sends what is due.
func (f *fixture) flushAt(after time.Duration) {
	f.t.Helper()
	f.now = t0.Add(after)
	f.ok(f.flushHeld(f.t.Context(), f.now))
	f.deliver()
}

// wantLast checks how many messages went out so far and what the last one says.
func (f *fixture) wantLast(sent int, title, body string) {
	f.t.Helper()
	if len(f.sent) != sent {
		f.t.Fatalf("sent %d messages, want %d", len(f.sent), sent)
	}
	if m := f.sent[sent-1]; m.Title != title || m.Body != body || m.Severity != notify.High {
		f.t.Errorf("message = %+v, want %q, %q", m, title, body)
	}
}

func plain(name string) string { return notify.Plain(name, maxNameText) }

func clock(after time.Duration) string { return t0.Add(after).Local().Format(timeFormat) }

const held = `SELECT count(*) FROM incident WHERE held = 1`

func TestManyThreatsAreBundled(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.channel("b", urlB)
	name := func(i int) string { return fmt.Sprintf("bad%02d.example", i) }
	for i := range 40 {
		f.now = t0.Add(time.Duration(i) * time.Second)
		f.hit(laptop4, name(i))
	}
	f.wantSent(1, 1)
	f.hit(laptop4, name(39)) // counts, stays held
	f.count(39, held)
	f.count(1, `SELECT count(*) FROM incident WHERE count = 2 AND held = 1`)
	for len(f.wake) > 0 {
		<-f.wake
	}
	f.flushAt(bundleWindow - time.Second)
	f.wantSent(1, 1)
	f.count(39, held)
	f.wantWoken(false)

	f.flushAt(bundleWindow)
	f.wantWoken(true)
	f.wantSent(2, 2)
	f.wantLast(4, "39 more threats blocked on laptop", fmt.Sprintf(
		"laptop asked for %s, %s, %s, %s, %s and 34 more names on a threat list since %s. They were blocked.",
		plain(name(39)), plain(name(38)), plain(name(37)), plain(name(36)), plain(name(35)), clock(time.Second)))
	f.count(0, held)
	f.count(39, `SELECT count(*) FROM incident WHERE notified_at = ?`, f.now.UnixMilli())
	f.count(2, `SELECT count(*) FROM delivery WHERE incident_id = (SELECT id FROM incident WHERE indicator = ?)`, name(39))
	f.flushAt(2 * bundleWindow)
	f.wantSent(2, 2)

	// What was in the bundle is told, a new name is not.
	f.hit(laptop4, name(7))
	f.wantSent(2, 2)
	f.count(0, held)
	f.hit(laptop4, "new.example")
	f.wantSent(3, 3)
	f.now = t0.Add(bundleWindow + renotifyAfter)
	f.hit(laptop4, name(7))
	f.wantSent(4, 4)
}

func TestBundleNames(t *testing.T) {
	for _, tc := range []struct {
		names int
		title string
		asked string
	}{
		{2, "2 more threats blocked on laptop", "b.example and a.example"},
		{3, "3 more threats blocked on laptop", "c.example, b.example and a.example"},
		{5, "5 more threats blocked on laptop", "e.example, d.example, c.example, b.example and a.example"},
		{6, "6 more threats blocked on laptop", "f.example, e.example, d.example, c.example, b.example and 1 more name"},
	} {
		f := newFixture(t)
		f.channel("a", urlA)
		f.hit(laptop4, "first.example")
		for i := range tc.names {
			f.hit(laptop4, string(rune('a'+i))+".example") // all at the same time: the id decides
		}
		f.flushAt(bundleWindow)
		f.wantLast(2, tc.title, "laptop asked for "+strings.ReplaceAll(tc.asked, ".example", strings.TrimPrefix(plain("x.example"), "x"))+
			" on a threat list since "+clock(0)+". They were blocked.")
	}
}

// The first message and the bundled one name a device alike, whatever address it asked from: else they read like two.
func TestThreatNamesTheIPv4Address(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.0.2.77', 2, 1), ('2001:db8::2', 2, 2)`)
	f.hit(tv, "bad.example")
	f.wantLast(1, "Threat blocked on 192.0.2.77", "192.0.2.77 asked for "+plain("www.bad.example")+" at "+
		clock(0)+". The name is on a threat list and was blocked.")
	f.hit(tv, "worse.example")
	f.flushAt(bundleWindow)
	f.wantLast(2, "Threat blocked on 192.0.2.77", "192.0.2.77 asked for "+plain("worse.example")+" at "+
		clock(0)+". The name is on a threat list and was blocked.")
}

func TestOneHeldThreat(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.0.2.77', 2, 1), ('192.0.2.2', 2, 2)`)
	f.hit(tv, "bad.example")
	f.now = t0.Add(time.Minute)
	f.hit(tv, "worse.example")
	f.now = t0.Add(2 * time.Minute)
	f.hit(tv, "worse.example")
	f.flushAt(bundleWindow)
	f.wantLast(2, "Threat blocked on 192.0.2.2", "192.0.2.2 asked for "+plain("worse.example")+" at "+
		clock(2*time.Minute)+". The name is on a threat list and was blocked.")
}

func TestPassedThreatIsNotHeld(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.hit(laptop4, "held.example")
	f.hit(laptop4, "both.example")
	f.now = t0.Add(5 * time.Minute)
	f.passedHit(laptop4, "both.example") // held so far
	f.wantLast(2, "Threat not blocked on laptop", "laptop asked for "+plain("www.both.example")+" at "+
		clock(5*time.Minute)+". The name is on a threat list. It was not blocked: blocking was paused.")
	f.count(1, held)
	f.passedHit(laptop4, "passed.example") // the owner knows by now that the pause lets threats through
	f.wantSent(2, 0)
	f.count(2, held)

	f.flushAt(bundleWindow)
	f.wantSent(2, 0)
	f.flushAt(5*time.Minute + bundleWindow)
	f.wantLast(3, "2 more threats on laptop, not all blocked", "laptop asked for "+plain("passed.example")+" and "+
		plain("held.example")+" on a threat list since "+clock(0)+". Not all were blocked: blocking was paused.")
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'passed.example' AND notified_passed = 1`)
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'held.example' AND notified_passed = 0`)
	f.count(1, `SELECT threat_notified_passed FROM device WHERE id = 1`)
}

func TestOneHeldThreatThatPassed(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.passedHit(laptop4, "bad.example")
	f.passedHit(laptop4, "worse.example")
	f.flushAt(bundleWindow)
	f.wantLast(2, "Threat not blocked on laptop", "laptop asked for "+plain("worse.example")+" at "+clock(0)+
		". The name is on a threat list. It was not blocked: blocking was paused.")
}

// What passed in a pause that was told and is over says nothing about a name that is held now.
func TestHeldThreatPassedBeforeItWasTold(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.passedHit(laptop4, "bad.example")
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'bad.example' AND notified_passed = 1`)

	f.now = t0.Add(renotifyAfter)
	f.hit(laptop4, "other.example")
	f.wantSent(2, 0)
	f.hit(laptop4, "bad.example")
	f.count(1, held+` AND indicator = 'bad.example' AND passed_at IS NOT NULL`)
	f.flushAt(renotifyAfter + bundleWindow)
	f.wantLast(3, "Threat blocked on laptop", "laptop asked for "+plain("bad.example")+" at "+clock(renotifyAfter)+
		". The name is on a threat list and was blocked.")
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'bad.example' AND notified_passed = 0`)
	f.count(1, `SELECT count(*) FROM device WHERE id = 1 AND threat_notified_passed = 0`)
}

// A device that never stops asking must not keep the held ones back.
func TestThreatBetweenTheWindowAndTheFlush(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.hit(laptop4, "worse.example")
	f.now = t0.Add(bundleWindow + time.Second)
	f.hit(laptop4, "worst.example")
	f.wantSent(1, 0)
	f.flushAt(bundleWindow + 2*time.Second)
	f.wantSent(2, 0)
	if got := f.sent[1].Title; got != "2 more threats blocked on laptop" {
		t.Errorf("title = %q", got)
	}
}

func TestHeldAfterTheClockWasSetBack(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.hit(laptop4, "worse.example")
	f.flushAt(-24 * time.Hour)
	f.wantSent(2, 0)
}

func TestHeldWhileMuted(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.hit(laptop4, "worse.example")
	f.ok(f.Mute(t.Context(), 1, time.Hour))
	f.count(1, held)
	f.flushAt(bundleWindow)
	f.count(0, held)
	f.count(1, `SELECT count(*) FROM delivery`)
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'worse.example' AND notified_at IS NULL`)
	f.flushAt(2 * time.Hour)
	f.wantSent(1, 0)
}

func TestHeldAndResolved(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	for _, name := range []string{"b.example", "c.example", "d.example"} {
		f.hit(laptop4, name)
	}
	f.ok(f.Resolve(t.Context(), 2))
	f.flushAt(bundleWindow)
	f.wantLast(2, "2 more threats blocked on laptop", "laptop asked for "+plain("d.example")+" and "+plain("c.example")+
		" on a threat list since "+clock(0)+". They were blocked.")

	f.hit(laptop4, "e.example")
	f.count(1, held+` AND state = 'open'`)
	f.ok(f.Resolve(t.Context(), 5))
	f.flushAt(2 * bundleWindow)
	f.wantSent(2, 0)
	f.hit(laptop4, "f.example") // nothing waits any longer
	f.wantSent(3, 0)
}

func TestHeldWithoutChannel(t *testing.T) {
	f := newFixture(t)
	c := f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.hit(laptop4, "worse.example")
	f.count(1, held)
	f.ok(f.SetChannelEnabled(t.Context(), c.ID, false))
	f.flushAt(bundleWindow)
	f.count(0, held)
	f.count(1, `SELECT count(*) FROM delivery`)
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'worse.example' AND notified_at IS NULL`)
	f.count(1, `SELECT count(*) FROM device WHERE id = 1 AND threat_notified_at = ?`, t0.UnixMilli())
}

// The message about several hangs on the newest of them. Dealing with that one must not silence the others.
func TestBundleOutlivesItsNewest(t *testing.T) {
	const bundled = `SELECT count(*) FROM incident WHERE notified_with = 4 AND notified_at = ?`
	acts := map[string]func(*fixture) error{
		"resolve": func(f *fixture) error { return f.Resolve(f.t.Context(), 4) },
		"allow":   func(f *fixture) error { return f.Allow(f.t.Context(), 4) },
	}
	// bundle leaves incident 1 told and 2 to 4 in one message, whose sending to b fails, and to a when down says so.
	bundle := func(t *testing.T, down bool) *fixture {
		f := newFixture(t)
		f.channel("a", urlA)
		f.channel("b", urlB)
		for _, name := range []string{"a.example", "b.example", "c.example", "d.example"} {
			f.hit(laptop4, name)
		}
		f.fail[urlB] = errors.New("down")
		if down {
			f.fail[urlA] = errors.New("down")
		}
		f.flushAt(bundleWindow)
		f.count(2, bundled, f.now.UnixMilli())
		f.count(2, `SELECT count(*) FROM incident WHERE notified_with IS NULL AND notified_at IS NOT NULL`)
		return f
	}
	for name, act := range acts {
		t.Run(name+" while pending", func(t *testing.T) {
			f := bundle(t, true)
			f.wantSent(1, 1)
			f.ok(act(f))
			f.count(2, held+` AND id IN (2, 3) AND notified_with IS NULL AND notified_at IS NULL`)
			f.count(2, held)
			clear(f.fail)
			f.flushAt(2*bundleWindow - time.Second) // the window of the message that was dropped stays
			f.wantSent(1, 1)
			f.flushAt(2 * bundleWindow)
			f.wantSent(2, 2)
			f.wantLast(4, "2 more threats blocked on laptop", "laptop asked for "+plain("c.example")+" and "+
				plain("b.example")+" on a threat list since "+clock(0)+". They were blocked.")
			f.count(0, held)
		})
		t.Run(name+" once sent to a channel", func(t *testing.T) {
			f := bundle(t, false)
			f.wantSent(2, 1)
			f.ok(act(f))
			f.count(0, held)
			f.count(2, bundled, f.now.UnixMilli())
			clear(f.fail)
			f.flushAt(2 * bundleWindow)
			f.wantSent(2, 1)
		})
	}

	t.Run("resolve another one", func(t *testing.T) {
		f := bundle(t, true)
		f.ok(f.Resolve(t.Context(), 2))
		f.count(0, held)
		f.count(2, `SELECT count(*) FROM delivery WHERE incident_id = 4 AND state = 'pending'`)
	})
	// Its own message was sent, the one about several was not: only that one counts.
	t.Run("newest told before", func(t *testing.T) {
		f := bundle(t, true)
		f.exec(`INSERT INTO delivery (incident_id, kind, channel_id, title, body, state, created_at, next_at)
			VALUES (4, 'incident', 1, '', '', 'sent', 1, 1)`)
		f.ok(f.Resolve(t.Context(), 4))
		f.count(2, held)
	})
	t.Run("told again on its own", func(t *testing.T) {
		f := bundle(t, false)
		f.now = t0.Add(bundleWindow + renotifyAfter)
		f.hit(laptop4, "b.example")
		f.count(1, `SELECT count(*) FROM incident WHERE id = 2 AND notified_with IS NULL AND notified_at = ?`,
			f.now.UnixMilli())
	})
}

func TestDevicesDoNotShareAWindow(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.hit(laptop4, "worse.example")
	f.now = t0.Add(5 * time.Minute)
	f.hit(tv, "bad.example")
	f.wantSent(2, 0)
	f.hit(tv, "worse.example")
	f.count(2, held)
	f.flushAt(bundleWindow)
	f.wantSent(3, 0)
	f.count(1, held+` AND device_id = 2`)
	f.flushAt(5*time.Minute + bundleWindow)
	f.wantSent(4, 0)
}

// Behaviour is neither held nor does it start a window.
func TestBehaviourIsNotBundled(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.behaviour(1)
	f.count(1, `SELECT count(*) FROM device WHERE id = 1 AND threat_notified_at IS NULL`)
	f.hit(laptop4, "bad.example")
	f.hit(laptop4, "worse.example")
	f.wantSent(2, 0)
	f.exec(`DELETE FROM incident WHERE kind = 'behaviour'`)
	f.wantWoken(true) // of the calls so far
	f.behaviourTx(true, true)
	f.deliver()
	f.wantSent(3, 0)
	f.count(1, held)
	f.count(0, held+` AND kind = 'behaviour'`)
}

func TestRunFlushesHeld(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.hit(laptop4, "worse.example")
	f.wantSent(1, 0)
	f.now = t0.Add(bundleWindow)
	f.flush = time.Millisecond
	stop := f.run()
	defer stop()
	waittest.For(t, "held message sent", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.sent) >= 2
	})
	stop()
	f.wantSent(2, 0)
	f.count(0, held)
}

func TestStaleList(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.exec(`INSERT INTO list (id, url, class, enabled, updated_at) VALUES
		(1, 'https://lists.example/k3y/threats.txt', 'threat', 1, ?1),
		(2, 'https://lists.example/off', 'threat', 0, ?1),
		(3, 'https://lists.example/never', 'threat', 1, NULL)`, t0.UnixMilli())
	check := func(after time.Duration, want int) {
		t.Helper()
		f.now = t0.Add(after)
		f.ok(f.checkStale(t.Context(), f.now))
		f.deliver()
		f.wantSent(want, 0)
	}
	check(staleAfter, 0)
	check(staleAfter+time.Hour, 1)
	m := f.sent[0]
	if m.Title != "A blocklist has not updated for 3 days" || m.Severity != notify.Normal ||
		!strings.Contains(m.Body, notify.Plain("lists.example", 100)) || strings.Contains(m.Body, "k3y") {
		t.Errorf("message = %+v", m)
	}
	f.count(1, `SELECT count(*) FROM delivery WHERE kind = 'stale_list' AND incident_id IS NULL`)
	check(staleAfter+2*time.Hour, 1)
	recovered := staleAfter + 3*time.Hour
	f.exec(`UPDATE list SET updated_at = ? WHERE id = 1`, t0.Add(recovered).UnixMilli())
	check(recovered, 1)
	f.count(0, `SELECT count(*) FROM list WHERE stale_notified = 1`)
	check(recovered+staleAfter+time.Hour, 2)
}

func TestStaleList_pasted(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.exec(`INSERT INTO list (id, url, content, class, enabled, updated_at) VALUES
		(1, NULL, 'bad.example', 'threat', 1, ?1),
		(2, 'https://lists.example/threats.txt', NULL, 'threat', 1, ?1)`, t0.UnixMilli())
	f.now = t0.Add(staleAfter + time.Hour)
	f.ok(f.checkStale(t.Context(), f.now))
	f.deliver()
	f.wantSent(1, 0)
	f.count(1, `SELECT count(*) FROM list WHERE stale_notified = 1`)
	f.count(1, `SELECT count(*) FROM list WHERE stale_notified = 1 AND id = 2`)
}

func TestStaleListWithoutChannel(t *testing.T) {
	f := newFixture(t)
	f.exec(`INSERT INTO list (id, url, class, enabled, updated_at) VALUES
		(1, 'https://lists.example/threats.txt', 'threat', 1, ?)`, t0.UnixMilli())
	check := func(after time.Duration, notified, sent int) {
		t.Helper()
		f.now = t0.Add(after)
		f.ok(f.checkStale(t.Context(), f.now))
		f.deliver()
		f.count(notified, `SELECT count(*) FROM list WHERE stale_notified = 1`)
		f.wantSent(sent, 0)
	}
	check(staleAfter+time.Hour, 0, 0)
	f.channel("a", urlA)
	check(staleAfter+2*time.Hour, 1, 1)
	check(staleAfter+3*time.Hour, 1, 1)
}

func TestChannelURLIsSecret(t *testing.T) {
	f := newFixture(t)
	f.channel("a-visible-name", urlA)
	var raw []byte
	files, err := filepath.Glob(filepath.Join(f.dir, "*")) // the write-ahead log too
	f.ok(err)
	for _, name := range files {
		b, err := os.ReadFile(name)
		f.ok(err)
		raw = append(raw, b...)
	}
	if !bytes.Contains(raw, []byte("a-visible-name")) {
		t.Fatal("the channel is not in the files searched")
	}
	for _, s := range []string{"s3cr3tpass", "topic-aaaa", "ntfy.example"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("%q is in the database in clear", s)
		}
	}
}

func TestAddChannelRefuses(t *testing.T) {
	f := newFixture(t)
	for _, url := range []string{"", "s3cr3tpass", "s3cr3tpass://x", "ntfy://u:s3cr3tpass@ntfy.example/t#x", "ntfy://%zz/s3cr3tpass",
		"nosuch://s3cr3tpass@host/x"} {
		_, err := f.AddChannel(t.Context(), "c", url)
		if !errors.Is(err, ErrInvalidChannel) || strings.Contains(err.Error(), "s3cr3tpass") {
			t.Errorf("%s: err = %v", url, err)
		}
	}
	if _, err := f.AddChannel(t.Context(), " ", urlA); !errors.Is(err, ErrInvalidChannel) {
		t.Errorf("empty name: %v", err)
	}
	f.count(0, `SELECT count(*) FROM channel`)
	f.channel("c", urlA)
	if _, err := f.AddChannel(t.Context(), "c", urlB); !errors.Is(err, ErrNameTaken) {
		t.Errorf("taken name: %v", err)
	}
}

func TestTestChannel(t *testing.T) {
	f := newFixture(t)
	c := f.channel("a", urlA)
	f.ok(f.SetChannelEnabled(t.Context(), c.ID, false))
	want := Channel{ID: c.ID, Name: "a", Service: "ntfy"}
	check := func() {
		t.Helper()
		got, err := f.Channels(t.Context())
		f.ok(err)
		if len(got) != 1 || !got[0].LastAt.Equal(want.LastAt) {
			t.Fatalf("channels = %+v, want %+v", got, want)
		}
		got[0].LastAt = want.LastAt
		if got[0] != want {
			t.Errorf("channel = %+v, want %+v", got[0], want)
		}
	}
	check()
	f.ok(f.TestChannel(t.Context(), c.ID))
	f.wantSent(1, 0)
	want.LastResult, want.LastAt = "ok", t0
	check()
	f.now = t0.Add(time.Minute)
	f.fail[urlA] = errors.New("refused s3cr3tpass")
	if err := f.TestChannel(t.Context(), c.ID); err == nil || err.Error() != "refused ***" {
		t.Errorf("err = %v", err)
	}
	want.LastResult, want.LastError, want.LastAt = "failed", "refused ***", f.now
	check()
	if err := f.TestChannel(t.Context(), 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown channel: %v", err)
	}
}

func TestWrongKey(t *testing.T) {
	f := newFixture(t)
	c := f.channel("a", urlA)
	f.Tracker = f.tracker(bytes.Repeat([]byte{8}, 32))
	if err := f.TestChannel(t.Context(), c.ID); !errors.Is(err, errDecrypt) {
		t.Errorf("err = %v", err)
	}
	got, err := f.Channels(t.Context())
	if err != nil || len(got) != 1 || got[0].Service != "" || got[0].LastResult != "failed" {
		t.Errorf("channels = %+v, %v", got, err)
	}
	if _, err := f.openURL([]byte("short")); !errors.Is(err, errDecrypt) {
		t.Errorf("short value: %v", err)
	}
	f.wantSent(0, 0)
}

func TestChannelGoneWithPendingDeliveries(t *testing.T) {
	f := newFixture(t)
	a, b := f.channel("a", urlA), f.channel("b", urlB)
	f.fail[urlA], f.fail[urlB] = errors.New("down"), errors.New("down")
	f.hit(laptop4, "bad.example")
	f.count(2, `SELECT count(*) FROM delivery WHERE state = 'pending'`)
	f.ok(f.SetChannelEnabled(t.Context(), a.ID, false))
	f.ok(f.SetChannelEnabled(t.Context(), a.ID, true))
	f.ok(f.DeleteChannel(t.Context(), b.ID))
	f.count(1, `SELECT count(*) FROM delivery`)
	f.count(0, `SELECT count(*) FROM delivery WHERE state = 'pending'`)
	clear(f.fail)
	f.now = t0.Add(time.Hour)
	f.deliver()
	f.wantSent(0, 0)
	for _, err := range []error{f.DeleteChannel(t.Context(), b.ID), f.SetChannelEnabled(t.Context(), b.ID, true)} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("unknown channel: %v", err)
		}
	}
}

func TestDeletedDevice(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.fail[urlA] = errors.New("down")
	f.hit(laptop4, "bad.example")
	f.exec(`DELETE FROM device WHERE id = 1`)
	f.count(0, `SELECT count(*) FROM delivery`)
	if err := f.handle(t.Context(), threat(laptop4, "bad.example", t0), t0); err == nil {
		t.Error("tracked a threat of a device that does not exist")
	}
	clear(f.fail)
	f.hit(tv, "bad.example")
	f.wantSent(1, 0)
}

func TestRecordDropsWhenFull(t *testing.T) {
	f := newFixture(t)
	for range queueSize + 3 { // nothing reads: a blocking Record would hang here
		f.Record(threat(laptop4, "bad.example", t0))
	}
	f.wantDropped(3, t0)
}

func (f *fixture) wantDropped(want uint64, at time.Time) {
	f.t.Helper()
	if n, last := f.Dropped(); n != want || !last.Equal(at) {
		f.t.Errorf("dropped = %d, last %v, want %d, %v", n, last, want, at)
	}
}

// run runs the tracker until the returned function is called.
func (f *fixture) run() (stop func()) {
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.Run(ctx) }()
	return func() { cancel(); waittest.Done(f.t, "Run ends", done) }
}

// deviceFails makes the first n device lookups fail, and tells about every one.
func (f *fixture) deviceFails(n int) (lookups chan struct{}) {
	device := f.opt.Device
	lookups = make(chan struct{}, 100)
	calls := 0 // Run asks for one device at a time
	f.opt.Device = func(ctx context.Context, ip netip.Addr, at time.Time) (int64, error) {
		defer func() { lookups <- struct{}{} }()
		if calls++; calls <= n {
			return 0, errors.New("database is locked")
		}
		return device(ctx, ip, at)
	}
	return lookups
}

func TestRunTriesAFailedThreatAgain(t *testing.T) {
	f := newFixture(t)
	lookups := f.deviceFails(2)
	stop := f.run()
	f.Record(threat(laptop4, "bad.example", t0))
	for range 3 {
		waittest.Recv(t, "a device lookup", lookups)
	}
	stop()
	f.count(1, `SELECT count(*) FROM incident WHERE count = 1`)
	f.wantDropped(0, time.Time{})
}

func TestRunCountsAThreatItGivesUp(t *testing.T) {
	f := newFixture(t)
	lookups := f.deviceFails(3)
	stop := f.run()
	f.Record(threat(laptop4, "bad.example", t0))
	f.Record(threat(tv, "worse.example", t0))
	for range 4 {
		waittest.Recv(t, "a device lookup", lookups)
	}
	stop()
	f.count(1, `SELECT count(*) FROM incident`)
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'worse.example'`)
	f.wantDropped(1, t0)
}

// A shutdown does not wait for the pause, and the threat gets its attempt all the same.
func TestShutdownDuringAPause(t *testing.T) {
	f := newFixture(t)
	f.pauses = []time.Duration{time.Hour}
	lookups := f.deviceFails(1)
	stop := f.run()
	f.Record(threat(laptop4, "bad.example", t0))
	waittest.Recv(t, "a device lookup", lookups)
	stop()
	f.count(1, `SELECT count(*) FROM incident`)
	f.wantDropped(0, time.Time{})
}

func TestDrainCountsWhatIsLeft(t *testing.T) {
	f := newFixture(t)
	f.grace = 10 * time.Millisecond // has to run out
	f.opt.Device = func(ctx context.Context, _ netip.Addr, _ time.Time) (int64, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	for range 3 {
		f.Record(threat(laptop4, "bad.example", t0))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// Straight to the end: Run may take an event before it sees that ctx ended, whose attempt has a timeout of its own.
	f.drain(ctx)
	f.count(0, `SELECT count(*) FROM incident`)
	f.wantDropped(3, t0)
}

// Lists downloaded less often than every 3 days are not stale all along.
func TestStaleListWithALongRefresh(t *testing.T) {
	f := newFixture(t)
	f.opt.Refresh = 6 * 24 * time.Hour
	f.channel("a", urlA)
	f.exec(`INSERT INTO list (id, url, class, enabled, updated_at) VALUES
		(1, 'https://lists.example/threats.txt', 'threat', 1, ?)`, t0.UnixMilli())
	for _, tc := range []struct {
		after time.Duration
		want  int
	}{{7 * 24 * time.Hour, 0}, {7*24*time.Hour + time.Hour, 1}} {
		f.now = t0.Add(tc.after)
		f.ok(f.checkStale(t.Context(), f.now))
		f.deliver()
		f.wantSent(tc.want, 0)
	}
	if len(f.sent) == 1 && f.sent[0].Title != "A blocklist has not updated for 7 days" {
		t.Errorf("title = %q", f.sent[0].Title)
	}
}

// behaviour opens or counts up device's behaviour incident and sends what is due.
func (f *fixture) behaviour(device int64) (id int64) {
	f.t.Helper()
	const deliveries = `SELECT count(*) FROM delivery`
	var before, after int
	f.ok(f.opt.DB.QueryRowContext(f.t.Context(), deliveries).Scan(&before))
	id, queued, err := f.OpenBehaviour(f.t.Context(), device, "Unusual behaviour", "Two signals at once.", f.now)
	f.ok(err)
	f.ok(f.opt.DB.QueryRowContext(f.t.Context(), deliveries).Scan(&after))
	if queued != (after > before) {
		f.t.Errorf("queued = %v with %d new deliveries", queued, after-before)
	}
	f.deliver()
	return id
}

// wantWoken checks that the delivery loop was told, which does not run here.
func (f *fixture) wantWoken(want bool) {
	f.t.Helper()
	got := false
	select {
	case <-f.wake:
		got = true
	default:
	}
	if got != want {
		f.t.Errorf("delivery loop woken = %v, want %v", got, want)
	}
}

func TestOpenBehaviour(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.channel("b", urlB)
	off := f.channel("off", "ntfy://ntfy.example/switched-off")
	f.ok(f.SetChannelEnabled(t.Context(), off.ID, false))
	id := f.behaviour(1)
	f.wantWoken(true)
	f.wantSent(1, 1)
	if len(f.sent) != 2 {
		t.Fatalf("sent %d messages, want 2", len(f.sent))
	}
	if m := f.sent[0]; m.Title != "Unusual behaviour" || m.Body != "Two signals at once." || m.Severity != notify.High {
		t.Errorf("message = %+v", m)
	}
	f.count(1, `SELECT count(*) FROM incident WHERE id = ? AND device_id = 1 AND kind = 'behaviour'
		AND indicator = 'behaviour' AND list_id IS NULL AND class = 'threat' AND state = 'open' AND count = 1
		AND notified_at = ?`, id, t0.UnixMilli())
	f.count(2, `SELECT count(*) FROM delivery WHERE kind = 'incident' AND incident_id = ?`, id)

	f.now = t0.Add(renotifyAfter - time.Minute)
	if again := f.behaviour(1); again != id {
		t.Errorf("second call counted on incident %d, want %d", again, id)
	}
	f.wantWoken(false)
	f.count(1, `SELECT count(*) FROM incident WHERE count = 2 AND first_seen = ? AND last_seen = ?`,
		t0.UnixMilli(), f.now.UnixMilli())
	f.wantSent(1, 1)

	f.now = t0.Add(renotifyAfter)
	f.behaviour(1)
	f.count(1, `SELECT count(*) FROM incident WHERE id = ? AND count = 3 AND notified_at = ?`, id, f.now.UnixMilli())
	f.wantSent(2, 2)
}

func TestOpenBehaviourAfterAResolvedOne(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	id := f.behaviour(1)
	f.wantSent(1, 0)
	f.ok(f.Resolve(t.Context(), id))

	// Another matter, although its device was notified lately.
	f.now = t0.Add(renotifyAfter / 2)
	next := f.behaviour(1)
	if next == id {
		t.Error("counted on a resolved incident")
	}
	f.wantSent(2, 0)
	f.behaviour(1)
	f.count(1, `SELECT count(*) FROM incident WHERE id = ? AND count = 2 AND notified_at = ?`, next, f.now.UnixMilli())
	f.wantSent(2, 0)

	// Mute holds for a new one too.
	f.ok(f.Resolve(t.Context(), next))
	f.ok(f.Mute(t.Context(), 1, time.Hour))
	f.behaviour(1)
	f.count(1, `SELECT count(*) FROM incident WHERE state = 'open' AND notified_at IS NULL`)
	f.wantSent(2, 0)
}

func TestTheSameNameAfterAResolvedOne(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.exec(`UPDATE incident SET state = 'resolved'`)
	f.now = t0.Add(renotifyAfter / 2)
	f.hit(laptop4, "bad.example")
	f.count(1, `SELECT count(*) FROM incident WHERE state = 'open'`)
	f.wantSent(1, 0) // the same matter again
}

func TestOpenBehaviourOfAnUnknownDevice(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	if id, queued, err := f.OpenBehaviour(t.Context(), 99, "t", "b", t0); !errors.Is(err, ErrNotFound) || id != 0 || queued {
		t.Errorf("incident %d, queued = %v, err = %v", id, queued, err)
	}
	f.count(0, `SELECT count(*) FROM incident`)
	f.count(0, `SELECT count(*) FROM delivery`)
}

func TestOpenBehaviourWhileMuted(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.ok(f.Mute(t.Context(), 1, time.Hour))
	f.behaviour(1)
	f.behaviour(1)
	f.count(1, `SELECT count(*) FROM incident WHERE count = 2 AND notified_at IS NULL`)
	f.count(0, `SELECT count(*) FROM delivery`)
	f.behaviour(2)
	f.wantSent(1, 0) // the other device's
	f.now = t0.Add(time.Hour)
	f.behaviour(1)
	f.wantSent(2, 0)
}

func TestBehaviourBesideAList(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "bad.example")
	f.behaviour(1)
	f.count(1, `SELECT count(*) FROM incident WHERE device_id = 1 AND state = 'open' AND kind = 'list'
		AND indicator = 'bad.example' AND count = 1`)
	f.count(1, `SELECT count(*) FROM incident WHERE device_id = 1 AND state = 'open' AND kind = 'behaviour' AND count = 1`)
	f.wantSent(2, 0) // the threat's message does not silence the other
}

func TestAllowBehaviour(t *testing.T) {
	f := newFixture(t)
	id := f.behaviour(1)
	if err := f.Allow(t.Context(), id); !errors.Is(err, ErrNoIndicator) {
		t.Errorf("err = %v", err)
	}
	f.count(0, `SELECT count(*) FROM rule`)
	f.count(1, `SELECT count(*) FROM incident WHERE id = ? AND state = 'open'`, id)
	if f.rulesChanged != 0 {
		t.Errorf("RulesChanged called %d times, want 0", f.rulesChanged)
	}
}

func TestDigest(t *testing.T) {
	f := newFixture(t)
	digest := func(want int) {
		t.Helper()
		if n, err := f.Digest(t.Context(), "3 signals", "What stood out today."); err != nil || n != want {
			t.Errorf("queued %d, %v, want %d", n, err, want)
		}
		f.wantWoken(want > 0)
		f.deliver()
	}
	off := f.channel("off", "ntfy://ntfy.example/switched-off")
	f.ok(f.SetChannelEnabled(t.Context(), off.ID, false))
	digest(0)
	f.count(0, `SELECT count(*) FROM delivery`)
	f.channel("a", urlA)
	f.channel("b", urlB)
	digest(2)
	f.wantSent(1, 1)
	if len(f.sent) != 2 {
		t.Fatalf("sent %d messages, want 2", len(f.sent))
	}
	if m := f.sent[0]; m.Title != "3 signals" || m.Body != "What stood out today." || m.Severity != notify.Normal {
		t.Errorf("message = %+v", m)
	}
	f.count(2, `SELECT count(*) FROM delivery WHERE kind = 'digest' AND incident_id IS NULL AND state = 'sent'`)
	f.count(0, `SELECT count(*) FROM incident`)
}

// inTx runs do in a transaction of the caller's and ends it with a commit or a rollback.
func (f *fixture) inTx(commit bool, do func(*sql.Tx)) {
	f.t.Helper()
	tx, err := f.st.DB.BeginTx(f.t.Context(), nil)
	f.ok(err)
	defer func() { _ = tx.Rollback() }()
	do(tx)
	if commit {
		f.ok(tx.Commit())
	} else {
		f.ok(tx.Rollback())
	}
}

// behaviourTx is OpenBehaviourTx in a transaction that commits or not.
func (f *fixture) behaviourTx(commit, wantQueued bool) (id int64) {
	f.t.Helper()
	f.inTx(commit, func(tx *sql.Tx) {
		var queued bool
		var err error
		id, queued, err = f.OpenBehaviourTx(f.t.Context(), tx, 1, "Unusual behaviour", "Two signals at once.", f.now)
		f.ok(err)
		if id == 0 || queued != wantQueued {
			f.t.Errorf("incident %d, queued = %v, want %v", id, queued, wantQueued)
		}
	})
	f.wantWoken(false) // the caller's part
	return id
}

func TestOpenBehaviourTx(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.behaviourTx(false, true)
	f.count(0, `SELECT count(*) FROM incident`)
	f.count(0, `SELECT count(*) FROM delivery`)
	f.deliver()
	f.wantSent(0, 0)

	// What was rolled back does not count as told.
	id := f.behaviourTx(true, true)
	f.count(1, `SELECT count(*) FROM incident WHERE id = ? AND kind = 'behaviour' AND count = 1 AND notified_at = ?`,
		id, t0.UnixMilli())
	f.count(1, `SELECT count(*) FROM delivery WHERE kind = 'incident' AND incident_id = ?`, id)
	f.deliver()
	f.wantSent(1, 0)

	f.now = t0.Add(renotifyAfter - time.Minute)
	if again := f.behaviourTx(true, false); again != id {
		t.Errorf("counted on incident %d, want %d", again, id)
	}
	f.now = t0.Add(renotifyAfter)
	f.behaviourTx(false, true)
	f.count(1, `SELECT count(*) FROM incident WHERE id = ? AND count = 2 AND notified_at = ?`, id, t0.UnixMilli())
	f.behaviourTx(true, true)
	f.deliver()
	f.wantSent(2, 0)
}

func TestOpenBehaviourTxWhileMuted(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.ok(f.Mute(t.Context(), 1, time.Hour))
	f.behaviourTx(true, false)
	f.count(1, `SELECT count(*) FROM incident WHERE notified_at IS NULL`)
	f.count(0, `SELECT count(*) FROM delivery`)
	f.now = t0.Add(time.Hour)
	f.behaviourTx(true, true)
	f.deliver()
	f.wantSent(1, 0)
}

func TestOpenBehaviourTxOfAnUnknownDevice(t *testing.T) {
	f := newFixture(t)
	f.inTx(false, func(tx *sql.Tx) {
		id, queued, err := f.OpenBehaviourTx(t.Context(), tx, 99, "t", "b", t0)
		if !errors.Is(err, ErrNotFound) || id != 0 || queued {
			t.Errorf("incident %d, queued = %v, err = %v", id, queued, err)
		}
	})
}

func TestDigestTx(t *testing.T) {
	f := newFixture(t)
	digest := func(commit bool, want int) {
		t.Helper()
		f.inTx(commit, func(tx *sql.Tx) {
			if n, err := f.DigestTx(t.Context(), tx, "3 signals", "What stood out today."); err != nil || n != want {
				t.Errorf("queued %d, %v, want %d", n, err, want)
			}
		})
		f.wantWoken(false)
		f.deliver()
	}
	digest(true, 0) // no channel
	f.channel("a", urlA)
	f.channel("b", urlB)
	digest(false, 2)
	f.count(0, `SELECT count(*) FROM delivery`)
	f.wantSent(0, 0)
	digest(true, 2)
	f.count(2, `SELECT count(*) FROM delivery WHERE kind = 'digest' AND incident_id IS NULL AND state = 'sent'`)
	f.wantSent(1, 1)
}

func TestWake(t *testing.T) {
	f := newFixture(t)
	f.Wake()
	f.Wake() // never blocks
	f.wantWoken(true)
	f.wantWoken(false)
}

func TestSetExplanation(t *testing.T) {
	f := newFixture(t)
	id := f.behaviour(1)
	f.hit(laptop4, "bad.example")
	f.count(2, `SELECT count(*) FROM incident WHERE explanation IS NULL`)
	for _, text := range []string{"Perhaps an update.", "Perhaps a backup."} {
		f.ok(f.SetExplanation(t.Context(), id, text))
		f.count(1, `SELECT count(*) FROM incident WHERE id = ? AND explanation = ?`, id, text)
	}
	var list int64
	f.ok(f.st.DB.QueryRowContext(t.Context(), `SELECT id FROM incident WHERE kind = 'list'`).Scan(&list))
	for name, id := range map[string]int64{"list": list, "unknown": 99} {
		if err := f.SetExplanation(t.Context(), id, "text"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s incident: err = %v, want ErrNotFound", name, err)
		}
	}
	f.count(1, `SELECT count(*) FROM incident WHERE explanation IS NOT NULL`)
}

func TestSendNotifyHidesURL(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // so that nothing goes out
	if err := sendNotify(ctx, urlA, notify.Message{Title: "t"}); err == nil || strings.Contains(err.Error(), "s3cr3tpass") {
		t.Errorf("err = %v", err)
	}
}

func TestRun(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.Run(ctx) }()
	stop := func() { cancel(); waittest.Done(t, "Run ends", done) }
	defer stop()

	bad := threat(laptop4, "bad.example", t0)
	bad.Client = netip.MustParseAddr("198.51.100.9") // its device is not found: Run has to go on
	f.Record(bad)
	f.Record(threat(laptop4, "bad.example", t0))
	waittest.For(t, "message sent", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.sent) >= 1
	})
	stop()
	f.wantSent(1, 0)
	f.count(1, `SELECT count(*) FROM delivery WHERE state = 'sent'`)
}

// Threats recorded before the shutdown become incidents, their messages wait for the next start.
func TestRunDrains(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.Record(threat(laptop4, "bad.example", t0))
	f.Record(threat(tv, "bad.example", t0))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f.Run(ctx)
	f.count(2, `SELECT count(*) FROM incident`)
	f.wantSent(0, 0)
	f.deliver()
	f.wantSent(2, 0)
}

func (f *fixture) restore(cs []CheckedChannel) []string {
	f.t.Helper()
	tx, err := f.st.DB.BeginTx(f.t.Context(), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	skipped, err := f.RestoreTx(f.t.Context(), tx, cs)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
	return skipped
}

// A channel that stays what it is keeps its deliveries, one that goes somewhere else by now does not.
func TestRestoreChannels(t *testing.T) {
	f := newFixture(t)
	for name, url := range map[string]string{"same": urlA, "moved": urlA, "gone": urlA} {
		c, err := f.AddChannel(t.Context(), name, url)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`INSERT INTO delivery (kind, channel_id, title, body, state, created_at, next_at)
			VALUES ('digest', ?, ?, '', 'pending', 1, 1)`, c.ID, name)
	}
	cs := []CheckedChannel{
		{"same", false, f.box.Seal(urlA)}, {"moved", true, f.box.Seal(urlB)}, {"new", true, f.box.Seal(urlB)},
		{"locked", true, []byte("sealed with another key")},
	}
	if skipped := f.restore(cs); !slices.Equal(skipped, []string{"locked"}) {
		t.Errorf("skipped = %q", skipped)
	}
	f.count(3, `SELECT count(*) FROM channel`)
	f.count(1, `SELECT count(*) FROM channel WHERE name = 'same' AND enabled = 0`)
	f.count(1, `SELECT count(*) FROM delivery`)
	f.count(1, `SELECT count(*) FROM delivery WHERE title = 'same' AND state = 'failed'`)
}

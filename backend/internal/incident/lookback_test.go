package incident

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/store"
)

func earlier(indicator string, at time.Time) Earlier {
	return Earlier{Indicator: indicator, Name: "www." + indicator, ListID: 3, AskedAt: at}
}

func (f *fixture) openEarlier(device int64, want int, finds ...Earlier) {
	f.t.Helper()
	opened, err := f.OpenEarlier(f.t.Context(), device, finds)
	f.ok(err)
	if opened != want {
		f.t.Errorf("opened %d, want %d", opened, want)
	}
	f.deliver()
}

func TestOpenEarlier(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	day := func(n int) time.Time { return t0.AddDate(0, 0, -n) }
	f.openEarlier(1, 2, earlier("old.example", day(9)), earlier("bad.example", day(5)), earlier("bad.example", day(2)),
		earlier("bad.example", day(7)))
	f.wantWoken(true)
	f.count(2, `SELECT count(*) FROM incident WHERE device_id = 1 AND kind = 'list' AND origin = 'lookback'
		AND class = 'threat' AND state = 'open' AND count = 1 AND list_id = 3 AND first_seen = ?1 AND last_seen = ?1
		AND passed_at IS NULL AND notified_at = ?1 AND notified_passed = 0`, t0.UnixMilli())
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'bad.example' AND asked_at = ?`, day(2).UnixMilli())
	f.count(1, `SELECT count(*) FROM incident WHERE indicator = 'old.example' AND asked_at = ?`, day(9).UnixMilli())

	f.wantSent(1, 0)
	line := func(name string, at time.Time) string {
		return fmt.Sprintf("%s (last on %s)", notify.Plain(name, maxNameText), at.Local().Format(timeFormat))
	}
	want := strings.Join([]string{
		"laptop asked for these names before a threat list knew them. They were not blocked then.",
		line("www.bad.example", day(2)), line("www.old.example", day(9)),
	}, "\n")
	if m := f.sent[0]; m.Title != "Earlier lookups now on a threat list: laptop" || m.Body != want {
		t.Errorf("message = %q, %q, want %q", m.Title, m.Body, want)
	}
}

func TestOpenEarlier_skipsWhatHadAnIncident(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.hit(laptop4, "open.example")
	f.hit(laptop4, "resolved.example")
	f.ok(f.Resolve(t.Context(), 2))
	f.wantSent(1, 0) // the second one was held
	f.wantWoken(true)

	f.openEarlier(1, 0, earlier("open.example", t0), earlier("resolved.example", t0))
	f.openEarlier(1, 0)
	f.wantWoken(false)
	f.count(2, `SELECT count(*) FROM incident`)
	f.count(0, held+` AND state = 'open'`)
	f.wantSent(1, 0)

	// The other device had none. Its own, once resolved, does not come back either.
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.0.2.2', 2, 1)`)
	f.openEarlier(2, 1, earlier("open.example", t0))
	f.wantSent(2, 0)
	if m := f.sent[1]; !strings.HasSuffix(m.Title, ": 192.0.2.2") || !strings.HasPrefix(m.Body, "192.0.2.2 asked") {
		t.Errorf("a device without a name: %q, %q", m.Title, m.Body)
	}
	f.ok(f.Resolve(t.Context(), 3))
	f.openEarlier(2, 0, earlier("open.example", t0))
	f.wantSent(2, 0)
}

// earlierText is what a message says about bare names, one line each.
func earlierText(at time.Time, names ...string) string {
	text := "laptop asked for these names before a threat list knew them. They were not blocked then."
	for _, name := range names {
		text += "\n" + plain(name) + " (last on " + at.Local().Format(timeFormat) + ")"
	}
	return text
}

// Decoys and earlier lookups go by the device's window too, and the message about several says what each one is.
func TestOpenEarlier_bundled(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	yesterday := t0.AddDate(0, 0, -1)
	f.hit(laptop4, "bad.example")
	f.openEarlier(1, 3, earlier("old.example", yesterday), earlier("older.example", yesterday), earlier("live.example", yesterday))
	f.decoyHit(laptop4, false)
	f.hit(laptop4, "worse.example")
	f.hit(laptop4, "live.example") // no longer only an earlier one
	f.wantSent(1, 0)
	f.count(5, held)
	f.flushAt(bundleWindow)
	f.wantLast(2, "5 more threats on laptop, not all blocked", strings.Join([]string{
		"laptop asked for " + plain("worse.example") + " and " + plain("live.example") + " on a threat list since " +
			clock(0) + ". They were blocked.",
		"laptop asked for " + plain("trap.example") + " at " + clock(0) +
			". It is a decoy name: nothing should ever ask for it.",
		earlierText(yesterday, "older.example", "old.example"),
	}, "\n"))
	f.count(0, held)

	f.openEarlier(1, 1, earlier("oldest.example", yesterday))
	f.wantSent(2, 0)
	f.flushAt(2 * bundleWindow)
	f.wantLast(3, "Earlier lookups now on a threat list: laptop", earlierText(yesterday, "oldest.example"))
}

// The message starts the device's window, and outlives the incident it hangs on.
func TestOpenEarlier_startsAWindow(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.fail[urlA] = errors.New("down")
	yesterday := t0.AddDate(0, 0, -1)
	f.openEarlier(1, 2, earlier("bad.example", t0), earlier("old.example", yesterday))
	f.count(1, `SELECT count(*) FROM incident WHERE id = 2 AND notified_with = 1`)
	f.hit(laptop4, "worse.example")
	f.count(1, held)
	f.ok(f.Resolve(t.Context(), 1))
	f.count(2, held)
	clear(f.fail)
	f.flushAt(bundleWindow)
	f.wantLast(1, "2 more threats on laptop, not all blocked", "laptop asked for "+plain("worse.example")+" at "+clock(0)+
		". The name is on a threat list and was blocked.\n"+earlierText(yesterday, "old.example"))
}

func TestHeldMessage_decoys(t *testing.T) {
	decoy := func(name string, passed bool) heldIncident {
		return heldIncident{
			indicator: name, origin: store.IncidentOriginDecoy, count: 1, first: t0.UnixMilli(), last: t0.UnixMilli(), passed: passed,
		}
	}
	asked := "laptop asked for " + plain("a.example") + " and " + plain("b.example") + " since " + clock(0) +
		". They are decoy names: nothing should ever ask for them."
	for _, tc := range []struct {
		held        []heldIncident
		title, body string
	}{
		{[]heldIncident{decoy("a.example", false), decoy("b.example", false)}, "2 more threats blocked on laptop", asked},
		{[]heldIncident{decoy("a.example", true), decoy("b.example", false)}, "2 more threats on laptop, not all blocked",
			asked + " Not all were blocked: blocking was paused."},
		{[]heldIncident{decoy("a.example", true)}, "Decoy name asked for, not blocked, on laptop", "laptop asked for " +
			plain("a.example") + " at " + clock(0) +
			". It is a decoy name: nothing should ever ask for it. It was not blocked: blocking was paused."},
	} {
		if title, body := heldMessage("laptop", tc.held); title != tc.title || body != tc.body {
			t.Errorf("message = %q, %q, want %q, %q", title, body, tc.title, tc.body)
		}
	}
}

func TestOpenEarlier_manyNames(t *testing.T) {
	for n, more := range map[int]string{10: "", 12: "and 2 more"} {
		f := newFixture(t)
		f.channel("a", urlA)
		var finds []Earlier
		for i := range n {
			finds = append(finds, earlier(fmt.Sprintf("bad%d.example", i), t0.Add(-time.Duration(i)*time.Hour)))
		}
		f.openEarlier(1, n, finds...)
		f.wantSent(1, 0)
		lines := strings.Split(f.sent[0].Body, "\n")[1:]
		if got := strings.Count(f.sent[0].Body, "(last on "); got != 10 {
			t.Errorf("%d names: %d listed", n, got)
		}
		if last := lines[len(lines)-1]; more != "" && last != more || more == "" && len(lines) != 10 {
			t.Errorf("%d names end with %q, want %q", n, last, more)
		}
		f.count(n, `SELECT count(*) FROM incident WHERE notified_at IS NOT NULL`)
	}
}

func TestOpenEarlier_muted(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.ok(f.Mute(t.Context(), 1, time.Hour))
	f.openEarlier(1, 2, earlier("bad.example", t0), earlier("worse.example", t0))
	f.count(2, `SELECT count(*) FROM incident WHERE state = 'open' AND notified_at IS NULL`)
	f.count(0, `SELECT count(*) FROM delivery`)
	f.wantWoken(false)
}

func TestOpenEarlier_unknownDevice(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.openEarlier(99, 0, earlier("bad.example", t0))
	f.count(0, `SELECT count(*) FROM incident`)
	f.wantSent(0, 0)
}

// The message about the earlier lookups counts as the first one about each of the names.
func TestOpenEarlier_thenALiveHit(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.openEarlier(1, 2, earlier("bad.example", t0.AddDate(0, 0, -1)), earlier("worse.example", t0.AddDate(0, 0, -2)))
	f.now = t0.Add(renotifyAfter - time.Minute)
	f.hit(laptop4, "bad.example")
	f.hit(laptop4, "worse.example")
	f.wantSent(1, 0)
	f.count(2, `SELECT count(*) FROM incident WHERE state = 'open' AND origin = 'lookback' AND count = 2`)
	f.count(2, `SELECT count(*) FROM incident`)
	f.now = t0.Add(renotifyAfter)
	f.hit(laptop4, "worse.example")
	f.wantSent(2, 0)
}

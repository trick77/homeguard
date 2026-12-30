package incident

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/detectiontest"
	"github.com/trick77/homeguard/internal/event"
)

func TestDetectionTest(t *testing.T) {
	const name = "a.detection-test.example"
	f := newFixture(t)
	f.channel("a", urlA)
	f.channel("b", urlB)
	f.fail[urlB] = errors.New("no such topic")
	f.exec(`UPDATE device SET muted_until = ? WHERE id = 1`, t0.Add(time.Hour).UnixMilli())
	reports := map[string]detectiontest.Report{}
	f.opt.Tested = func(name string, r detectiontest.Report) { reports[name] = r }

	f.Record(event.Event{Time: t0, Client: laptop4, Name: name, Rule: name, Result: event.ThreatBlocked, Test: true})
	f.process()
	if want := (detectiontest.Report{At: t0, Device: "laptop", Muted: true}); reports[name] != want {
		t.Errorf("report %+v, want %+v", reports[name], want)
	}
	f.wantDeliveries(TestDelivery{Channel: "a", State: "pending"}, TestDelivery{Channel: "b", State: "pending"})
	f.deliver()
	f.wantDeliveries(TestDelivery{Channel: "a", State: "sent"},
		TestDelivery{Channel: "b", State: "failed", Error: "no such topic"})
	f.wantSent(1, 0)
	if m := f.sent[0]; m.Title != "Detection test on laptop" || !strings.Contains(m.Body, "This is a test") {
		t.Errorf("message %+v", m)
	}
	f.count(0, `SELECT count(*) FROM incident`)

	// A threat right after it goes out at once.
	f.exec(`UPDATE device SET muted_until = NULL`)
	f.hit(laptop4, "evil.example")
	f.wantSent(2, 0)

	// The next test clears up after the last.
	f.now = f.now.Add(keepTests + time.Minute)
	f.Record(event.Event{Client: laptop4, Name: name, Result: event.Allowed, Passed: event.ThreatBlocked, Test: true})
	f.process()
	f.deliver()
	f.count(2, `SELECT count(*) FROM delivery WHERE kind = 'test'`)
	if m := f.sent[len(f.sent)-1]; !strings.Contains(m.Body, "not blocked: blocking was paused") {
		t.Errorf("message %+v", m)
	}
}

// A message left over from before a restart is not sent once the test is over.
func TestDetectionTest_late(t *testing.T) {
	f := newFixture(t)
	f.channel("a", urlA)
	f.Record(event.Event{Client: laptop4, Name: "a.example", Result: event.ThreatBlocked, Test: true})
	f.process()
	f.now = f.now.Add(detectiontest.Keep)
	f.deliver()
	f.wantSent(0, 0)
	f.wantDeliveries(TestDelivery{Channel: "a", State: "failed", Error: "not sent in time"})
}

func TestDetectionTest_lost(t *testing.T) {
	f := newFixture(t)
	var got []detectiontest.Report
	f.opt.Tested = func(_ string, r detectiontest.Report) { got = append(got, r) }
	test := event.Event{Client: netip.MustParseAddr("192.0.2.9"), Name: "a.example", Result: event.ThreatBlocked, Test: true}
	if !f.track(t.Context(), t.Context(), test) { // no device has that address
		t.Error("not given up")
	}
	for range cap(f.queue) + 1 {
		f.Record(test)
	}
	if lost := (detectiontest.Report{Lost: true}); !slices.Equal(got, []detectiontest.Report{lost, lost}) {
		t.Errorf("reports %+v, want one per way to lose it", got)
	}
}

func (f *fixture) wantDeliveries(want ...TestDelivery) {
	f.t.Helper()
	if got, err := f.TestDeliveries(f.t.Context(), t0); err != nil || !slices.Equal(got, want) {
		f.t.Errorf("deliveries %+v, %v, want %+v", got, err, want)
	}
}

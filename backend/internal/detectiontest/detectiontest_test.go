package detectiontest

import (
	"errors"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/redirect"
)

type fixture struct {
	*Tester
	t              *testing.T
	now            time.Time
	all, incidents []event.Event
	rec            event.Recorder
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, now: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	f.Tester = New(func() time.Time { return f.now })
	f.rec = f.Recorder(
		event.Func(func(e event.Event) { f.all = append(f.all, e) }),
		event.Func(func(e event.Event) { f.incidents = append(f.incidents, e) }),
	)
	return f
}

func (f *fixture) want(id string, want State) {
	f.t.Helper()
	if got, err := f.Get(id); err != nil || got.State != want {
		f.t.Errorf("state %q, %v, want %q", got.State, err, want)
	}
}

type nothing struct{}

func (nothing) Match(int64, string) filter.Verdict { return filter.Verdict{Rule: "other"} }

func (nothing) ListedExcept(class filter.Class, name string, _ func(string) bool) filter.Verdict {
	return filter.Verdict{Class: class, Rule: name}
}

func TestTester(t *testing.T) {
	f := newFixture(t)
	x := f.Start()
	f.want(x.ID, Waiting)
	if f.Asked(redirect.Query{Name: x.Name}) {
		t.Error("a test under way ends early")
	}
	f.want(x.ID, Refused)
	f.Asked(redirect.Query{Name: x.Name, Served: true})
	f.want(x.ID, Arrived)

	m := f.Matcher(nothing{})
	if v := m.Match(1, x.Name); !v.Blocked || v.Class != filter.Threat || v.Rule != x.Name {
		t.Errorf("verdict %+v", v)
	}
	for _, name := range []string{"a.example", "below." + x.Name, zone, "not" + zone} {
		if v := m.Match(1, name); v.Rule != "other" {
			t.Errorf("%s: verdict %+v", name, v)
		}
	}
	listed := filter.Verdict{Class: filter.Engines, Rule: "a.example"}
	if v := m.ListedExcept(filter.Engines, "a.example", nil); v != listed {
		t.Errorf("listed: %+v", v)
	}

	f.rec.Record(event.Event{Name: x.Name, Result: event.Allowed})
	f.want(x.ID, Missed)
	for range 2 {
		f.rec.Record(event.Event{Name: x.Name, Result: event.ThreatBlocked})
	}
	f.want(x.ID, Blocked)
	f.Asked(redirect.Query{Name: x.Name, Served: true}) // the next type must not hide that
	f.want(x.ID, Blocked)
	if len(f.incidents) != 1 || !f.incidents[0].Test {
		t.Errorf("told the incidents %+v, want one marked event", f.incidents)
	}

	f.rec.Record(event.Event{Name: "a.example", Result: event.ThreatBlocked})
	if len(f.all) != 1 || f.all[0].Test || f.all[0].Name != "a.example" || len(f.incidents) != 1 {
		t.Errorf("other events: %+v", f.all)
	}

	f.Reported(x.Name, Report{Device: "laptop"})
	if got, _ := f.Get(x.ID); got.Report == nil || got.Report.Device != "laptop" {
		t.Errorf("report %+v", got.Report)
	}
}

func TestTester_paused(t *testing.T) {
	f := newFixture(t)
	x := f.Start()
	f.rec.Record(event.Event{Name: x.Name, Result: event.Allowed, Passed: event.ThreatBlocked})
	f.want(x.ID, Passed)
	if len(f.incidents) != 1 {
		t.Errorf("told the incidents %d times", len(f.incidents))
	}
}

func TestTester_lost(t *testing.T) {
	f := newFixture(t)
	x := f.Start()
	ask := func() { f.rec.Record(event.Event{Name: x.Name, Result: event.ThreatBlocked}) }
	ask()
	f.Reported(x.Name, Report{Lost: true})
	for range 2 {
		ask()
	}
	f.want(x.ID, Blocked)
	if got, _ := f.Get(x.ID); got.Report != nil || len(f.incidents) != 2 {
		t.Errorf("report %+v, told the incidents %d times, want once more", got.Report, len(f.incidents))
	}
}

// Late questions for a test that is over must neither leave the house nor raise an alarm.
func TestTester_over(t *testing.T) {
	f := newFixture(t)
	x := f.Start()
	f.now = f.now.Add(Keep)
	if _, err := f.Get(x.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("error %v", err)
	}
	for _, name := range []string{x.Name, zone, "below." + x.Name} {
		if !f.Asked(redirect.Query{Name: name, Served: true}) {
			t.Errorf("%s goes on", name)
		}
	}
	if f.Asked(redirect.Query{Name: "not" + zone, Served: true}) {
		t.Error("another name ends here")
	}
	f.rec.Record(event.Event{Name: x.Name, Result: event.ThreatBlocked})
	if len(f.all)+len(f.incidents) != 0 {
		t.Errorf("recorded %+v, %+v", f.all, f.incidents)
	}
}

func TestTester_oldestGivesWay(t *testing.T) {
	f := newFixture(t)
	first := f.Start()
	for range maxTests {
		f.now = f.now.Add(time.Second)
		f.want(f.Start().ID, Waiting)
	}
	if _, err := f.Get(first.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("error %v", err)
	}
}

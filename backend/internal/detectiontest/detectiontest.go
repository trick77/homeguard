// Package detectiontest finds out whether a threat would be noticed: a device in the home asks for a name nobody else asks
// for, which goes the way of one on a threat list, through the filter and the queue of the incidents to the owner's
// channels. It leaves no incident, no log entry and nothing in the device's profile.
package detectiontest

import (
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/redirect"
)

const (
	// zone holds the names of all tests. Not below .test or .invalid: resolvers answer those themselves, and one between
	// a device and this server would keep them.
	zone = "detection-test.example"
	// maxTests at once, the oldest one gives way.
	maxTests = 16
)

// Keep is how long a test lasts.
const Keep = 15 * time.Minute

// ErrNotFound is a test that is over or never was.
var ErrNotFound = errors.New("test not found")

// State is how far the question came.
type State string

const (
	// Waiting has not arrived.
	Waiting State = "waiting"
	// Refused arrived from an address this server does not answer.
	Refused State = "refused"
	// Arrived got no answer, or not yet: the rate limit drops it without one.
	Arrived State = "arrived"
	// Missed was answered, but not taken for a threat: a rewrite or a local domain of the owner's covers the name.
	Missed State = "missed"
	// Blocked was taken for a threat and blocked.
	Blocked State = "blocked"
	// Passed was taken for a threat and let through by a pause.
	Passed State = "passed"
)

func (s State) recognised() bool { return s == Blocked || s == Passed }

// Report is what the incidents made of a recognised question.
type Report struct {
	At     time.Time // when the messages were queued
	Device string
	Muted  bool // a real threat on this device would not be told
	Lost   bool // it was dropped, as a threat would have been: nothing else holds, the next question tries again
}

// Test is one test.
type Test struct {
	ID, Name string
	State    State
	Report   *Report // nil: not that far yet
}

type test struct {
	Test
	started time.Time
}

// Tester keeps the tests under way, in memory only. Safe for concurrent use.
type Tester struct {
	now func() time.Time

	mu    sync.Mutex
	tests map[string]*test // by name
}

// New returns a Tester; now is nil for time.Now.
func New(now func() time.Time) *Tester {
	if now == nil {
		now = time.Now
	}
	return &Tester{now: now, tests: map[string]*test{}}
}

// Start begins a test.
func (t *Tester) Start() Test {
	id := strings.ToLower(rand.Text())
	t.mu.Lock()
	defer t.mu.Unlock()
	t.drop()
	if len(t.tests) >= maxTests {
		var oldest *test
		for _, x := range t.tests {
			if oldest == nil || x.started.Before(oldest.started) {
				oldest = x
			}
		}
		delete(t.tests, oldest.Name)
	}
	x := &test{Test: Test{ID: id, Name: nameOf(id), State: Waiting}, started: t.now()}
	t.tests[x.Name] = x
	return x.Test
}

// Get returns a test, or ErrNotFound.
func (t *Tester) Get(id string) (Test, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.drop()
	x := t.tests[nameOf(id)]
	if x == nil {
		return Test{}, ErrNotFound
	}
	return x.Test, nil
}

func nameOf(id string) string { return id + "." + zone }

// ours is called on every query, so any other name costs no lock.
func ours(name string) bool {
	rest, ok := strings.CutSuffix(name, zone)
	return ok && (rest == "" || strings.HasSuffix(rest, "."))
}

// Asked notes a query and reports whether it ends here: its name is one of the tests', but of none under way. Such a name
// exists nowhere.
func (t *Tester) Asked(q redirect.Query) bool {
	if !ours(q.Name) {
		return false
	}
	return !t.change(q.Name, func(x *test) {
		switch {
		case x.State.recognised():
		case q.Served:
			x.State = Arrived
		default:
			x.State = Refused
		}
	})
}

// Matcher decides about a normalized name for the clients of a policy.
type Matcher interface {
	Match(policy int64, name string) filter.Verdict
	// ListedExcept is the verdict of the lists Match leaves out; a test's name is on none of them.
	ListedExcept(class filter.Class, name string, skip func(domain string) bool) filter.Verdict
}

type matcher struct {
	Matcher
	t *Tester
}

// Matcher returns m, but with the name of every test under way on a threat list.
func (t *Tester) Matcher(m Matcher) Matcher { return matcher{m, t} }

// Match implements Matcher.
func (m matcher) Match(policy int64, name string) filter.Verdict {
	if ours(name) && m.t.change(name, func(*test) {}) {
		return filter.Verdict{Blocked: true, Rule: name, Class: filter.Threat}
	}
	return m.Matcher.Match(policy, name)
}

// Recorder returns a Recorder that hands every event to all, but those of a test only to incidents, and only the first
// one, unless it was lost: a device asks for more than one type.
func (t *Tester) Recorder(all, incidents event.Recorder) event.Recorder {
	return event.Func(func(e event.Event) {
		if !ours(e.Name) {
			all.Record(e)
			return
		}
		first := false
		t.change(e.Name, func(x *test) {
			lost := x.Report != nil && x.Report.Lost
			if lost {
				x.Report = nil
			}
			switch {
			case x.State.recognised() && !lost:
			case e.Result == event.ThreatBlocked:
				x.State, first = Blocked, true
			case e.Passed == event.ThreatBlocked:
				x.State, first = Passed, true
			default:
				x.State = Missed
			}
		})
		if first {
			e.Test = true
			incidents.Record(e)
		}
	})
}

// Reported notes what the incidents made of the test's question.
func (t *Tester) Reported(name string, r Report) {
	t.change(name, func(x *test) { x.Report = &r })
}

// change runs f on the test with a name and reports whether there is one.
func (t *Tester) change(name string, f func(*test)) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.drop()
	x := t.tests[name]
	if x == nil {
		return false
	}
	f(x)
	return true
}

// drop forgets the tests that are over. The caller holds mu.
func (t *Tester) drop() {
	for name, x := range t.tests {
		if t.now().Sub(x.started) >= Keep {
			delete(t.tests, name)
		}
	}
}

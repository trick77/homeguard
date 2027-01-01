// Package behaviour notices when a device does what it never did before.
package behaviour

import (
	"container/list"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/trick77/homeguard/internal/store"
)

// How far back the detectors look.
const (
	NXBurstWindow     = 10 * time.Minute
	DomainBurstWindow = 10 * time.Minute
	LookupDataWindow  = time.Hour
	EscalationWindow  = 24 * time.Hour
)

const (
	// windowCap bounds the keys a Window holds, far above every fixed threshold.
	windowCap = 4096
	// beaconGap is how many median intervals of silence end a run of regular calls.
	beaconGap = 3
	// beaconRhythm is how many intervals a run needs to show a rhythm.
	beaconRhythm = 3
)

// Level is how readily a signal is raised.
type Level string

// The levels, from the fewest signals to the most.
const (
	Low    Level = "low"
	Normal Level = "normal"
	High   Level = "high"
)

// ParseLevel returns the level named s, false for an unknown one.
func ParseLevel(s string) (Level, bool) {
	l := Level(s)
	return l, l == Low || l == Normal || l == High
}

// Thresholds holds the limits of every detector at one level. All of them are inclusive but YoungAge.
type Thresholds struct {
	// QuietPerDay is the most new domains on any day a quiet device has.
	QuietPerDay int

	BeaconQueries     int
	BeaconVariation   float64 // most coefficient of variation of the intervals
	BeaconSpan        time.Duration
	BeaconMinInterval time.Duration // of the median
	BeaconMaxInterval time.Duration
	BeaconMerge       time.Duration // queries this close to the previous kept one are the same call

	NXDomains   int // distinct domains within NXBurstWindow
	LookupNames int // distinct names within LookupDataWindow

	// How many distinct domains within DomainBurstWindow are a burst: that many times what is usual for the device, but
	// never fewer than BurstLeast. BurstUnknown goes for a device of which nobody can say yet what is usual.
	BurstFactor  int
	BurstLeast   int
	BurstUnknown int

	// YoungAge is the age from which a domain is no longer young.
	YoungAge time.Duration

	EscalateSignals  int
	EscalateDistinct bool // count kinds, not signals
}

// For returns the thresholds of a level, those of Normal for an unknown one.
func For(l Level) Thresholds {
	const day = 24 * time.Hour
	t := Thresholds{
		QuietPerDay:       3,
		BeaconQueries:     12,
		BeaconVariation:   0.10,
		BeaconSpan:        2 * time.Hour,
		BeaconMinInterval: 30 * time.Second,
		BeaconMaxInterval: time.Hour,
		BeaconMerge:       2 * time.Second,
		NXDomains:         30,
		LookupNames:       40,
		BurstFactor:       4,
		BurstLeast:        50,
		BurstUnknown:      500,
		YoungAge:          30 * day,
		EscalateSignals:   2,
		EscalateDistinct:  true,
	}
	switch l {
	case Low:
		t.QuietPerDay = 1
		t.BeaconQueries, t.BeaconVariation = 24, 0.05
		t.NXDomains, t.LookupNames = 60, 100
		t.BurstFactor, t.BurstLeast, t.BurstUnknown = 8, 100, 1000
		t.YoungAge = 14 * day
		t.EscalateSignals = 3
	case High:
		t.QuietPerDay = 8
		t.BeaconQueries, t.BeaconVariation = 8, 0.20
		t.NXDomains, t.LookupNames = 15, 15
		t.BurstFactor, t.BurstLeast, t.BurstUnknown = 3, 30, 300
		t.YoungAge = 90 * day
		t.EscalateDistinct = false
	}
	return t
}

// Quiet says whether a device rarely asks for something new, given its number of new domains on each recent day. Only
// then is a new destination worth a signal: on a busy device it is everyday life.
func Quiet(newPerDay []int, t Thresholds) bool {
	for _, n := range newPerDay {
		if n > t.QuietPerDay {
			return false
		}
	}
	return true
}

// BeaconResult describes a regular call to one domain.
type BeaconResult struct {
	Count    int           // calls, merged queries counted once
	Interval time.Duration // median
	Span     time.Duration // first call to last, without the long silences
}

// Beacon says whether the queries for one domain come at nearly equal intervals, as a program calling home does. A long
// silence parts them into runs. The latest one is enough when it is a beacon by itself; earlier ones that are regular
// too and have its rhythm count with it, and the silences not at all: a device asleep at night would otherwise hide a
// slow beacon for good. The times need no order and are left as they are.
func Beacon(times []time.Time, t Thresholds) (BeaconResult, bool) {
	sorted := slices.SortedFunc(slices.Values(times), time.Time.Compare)
	var calls []time.Time
	for _, at := range sorted {
		if len(calls) == 0 || at.Sub(calls[len(calls)-1]) > t.BeaconMerge {
			calls = append(calls, at)
		}
	}
	runs := beaconRuns(calls)
	if len(runs) == 0 {
		return BeaconResult{}, false
	}
	latest := runs[len(runs)-1:]
	rhythm := median(latest[0])
	alike := slices.DeleteFunc(slices.Clone(runs[:len(runs)-1]), func(run []time.Duration) bool {
		return (median(run)-rhythm).Abs().Seconds() > t.BeaconVariation*rhythm.Seconds() ||
			variation(run) > t.BeaconVariation
	})
	together := append(alike, latest[0])
	// One interval cannot be irregular: a domain only ever asked for in pairs would pass as regular. So short runs count
	// only along with one long enough to show a rhythm.
	rhythmic := slices.ContainsFunc(together, func(run []time.Duration) bool { return len(run) >= beaconRhythm })
	// All together first, only for the figures of the result: they tell more. An earlier run never hides the latest one.
	if rhythmic {
		if b, ok := beaconOf(together, t); ok {
			return b, true
		}
	}
	return beaconOf(latest, t)
}

// beaconOf judges runs as one.
func beaconOf(runs [][]time.Duration, t Thresholds) (BeaconResult, bool) {
	intervals := slices.Concat(runs...)
	slices.Sort(intervals)
	b := BeaconResult{Count: len(intervals) + len(runs), Interval: median(intervals)}
	for _, d := range intervals {
		b.Span += d
	}
	if b.Count < t.BeaconQueries || b.Span < t.BeaconSpan || variation(intervals) > t.BeaconVariation ||
		b.Interval < t.BeaconMinInterval || b.Interval > t.BeaconMaxInterval {
		return BeaconResult{}, false
	}
	return b, true
}

// variation returns the coefficient of variation of durations, at least one.
func variation(intervals []time.Duration) float64 {
	var sum, squares float64
	for _, d := range intervals {
		sum += d.Seconds()
	}
	mean := sum / float64(len(intervals))
	for _, d := range intervals {
		off := d.Seconds() - mean
		squares += off * off
	}
	return math.Sqrt(squares/float64(len(intervals))) / mean
}

// beaconRuns parts ordered calls at the long silences and returns the intervals of each run, sorted. A call with a long
// silence on both sides is no run.
func beaconRuns(calls []time.Time) [][]time.Duration {
	var runs [][]time.Duration
	var run []time.Duration
	for i := 1; i < len(calls); i++ {
		interval := calls[i].Sub(calls[i-1])
		if len(run) > 0 && interval > beaconGap*median(run) {
			runs, run = append(runs, run), nil
			continue
		}
		// After a run's first call nothing tells a silence from an interval yet, only the next interval does.
		if len(run) == 1 && run[0] > beaconGap*interval {
			run = run[:0]
		}
		at, _ := slices.BinarySearch(run, interval)
		run = slices.Insert(run, at, interval)
	}
	if len(run) > 0 {
		runs = append(runs, run)
	}
	return runs
}

// median of sorted durations, at least one.
func median(sorted []time.Duration) time.Duration {
	mid := len(sorted) / 2
	if len(sorted)%2 == 0 {
		return (sorted[mid-1] + sorted[mid]) / 2
	}
	return sorted[mid]
}

// NXBurst says whether that many distinct domains that do not exist, asked for within NXBurstWindow, are a burst.
func NXBurst(distinct int, t Thresholds) bool { return distinct >= t.NXDomains }

const (
	// usualHours is how many active hours tell what is usual for a device. With fewer, one quiet evening would: a laptop
	// opened the next morning passed for a burst.
	usualHours = 24
	// usualDays is on how many days a device has to be that busy for it to be usual, however few hours it is. One more
	// than a burst around midnight touches.
	usualDays = 3
)

// Usual returns how many distinct domains a device asks for within DomainBurstWindow when it is busy, from the most it
// did in each hour and on each day it was active; 0 when these are too few to tell. It is the 90th percentile of the
// hours and not the most ever: one burst, which may reach into the next hour, would hide every later one. But a computer
// that is always on and used in the evenings is busy in fewer hours than that, so what it does day after day counts too.
func Usual(hours, days []int) int {
	if len(hours) < usualHours {
		return 0
	}
	sorted := slices.Sorted(slices.Values(hours))
	usual := sorted[len(sorted)-1-len(sorted)/10]
	if len(days) >= usualDays {
		usual = max(usual, slices.Sorted(slices.Values(days))[len(days)-usualDays])
	}
	return usual
}

// BurstLimit is from how many distinct domains on, asked for within DomainBurstWindow, a device with that usual number, 0
// for unknown, has a burst. Never more than a Window can count.
func BurstLimit(usual int, t Thresholds) int {
	if usual <= 0 {
		return t.BurstUnknown
	}
	return min(max(t.BurstLeast, t.BurstFactor*usual), windowCap)
}

// LookupData says whether that many distinct names under one domain that pass DataLabel, asked for within
// LookupDataWindow, carry data out.
func LookupData(distinct int, t Thresholds) bool { return distinct >= t.LookupNames }

// DataLabel says whether the part of name before its registrable domain is long and random enough to be encoded data.
// Long readable names pass as well: only many distinct ones mean something.
func DataLabel(name, registrable string) bool {
	const (
		minLength  = 24
		minEntropy = 3.5
		// Hex tops out at 4 bits per character: of random labels of 24 only about 45 % reach 3.5.
		minHexEntropy = 3.0
	)
	p := Prefix(name, registrable)
	if utf8.RuneCountInString(p) < minLength {
		return false
	}
	if strings.Trim(p, "0123456789abcdefABCDEF") == "" {
		return Entropy(p) >= minHexEntropy
	}
	return Entropy(p) >= minEntropy
}

// Young says whether a domain was registered only recently. A date in the future is a mistake, not a young domain.
func Young(registered, now time.Time, t Thresholds) bool {
	return !registered.After(now) && now.Sub(registered) < t.YoungAge
}

// Escalates says whether the signals of one device within EscalationWindow, one kind per signal, add up to an incident.
// Unusual behaviour towards a freshly registered domain does at every level, a bypass or a VPN counts at none.
func Escalates(kinds []string, t Thresholds) bool {
	kinds = slices.DeleteFunc(slices.Clone(kinds), aboutSight)
	if slices.Contains(kinds, store.SignalYoungDestination) {
		return true
	}
	if !t.EscalateDistinct {
		return len(kinds) >= t.EscalateSignals
	}
	distinct := map[string]struct{}{}
	for _, k := range kinds {
		distinct[k] = struct{}{}
	}
	return len(distinct) >= t.EscalateSignals
}

// Window counts the distinct keys seen within a duration, measured back from the newest event. It holds at most
// windowCap keys: beyond that the oldest goes, and the count stays at the cap. Not safe for concurrent use.
type Window struct {
	d     time.Duration
	order *list.List // of seen, oldest first
	byKey map[string]*list.Element
}

type seen struct {
	key string
	at  time.Time
}

// NewWindow returns an empty window of the given length.
func NewWindow(d time.Duration) *Window {
	return &Window{d: d, order: list.New(), byKey: map[string]*list.Element{}}
}

// Add records key and returns how many distinct keys the window holds now. Events may come late; one older than the
// window changes nothing.
func (w *Window) Add(key string, at time.Time) (distinct int) {
	if old, ok := w.byKey[key]; ok {
		if !at.After(old.Value.(seen).at) {
			return w.order.Len()
		}
		w.order.Remove(old)
	}
	// Late events are only slightly late, so the place is near the end.
	after := w.order.Back()
	for after != nil && after.Value.(seen).at.After(at) {
		after = after.Prev()
	}
	if after == nil {
		w.byKey[key] = w.order.PushFront(seen{key, at})
	} else {
		w.byKey[key] = w.order.InsertAfter(seen{key, at}, after)
	}
	newest := w.Newest()
	for {
		front := w.order.Front()
		oldest := front.Value.(seen)
		if w.order.Len() <= windowCap && newest.Sub(oldest.at) <= w.d {
			return w.order.Len()
		}
		w.order.Remove(front)
		delete(w.byKey, oldest.key)
	}
}

// Newest returns the time of the newest event, zero for an empty window. One older than the window's length holds
// nothing of use and can be dropped.
func (w *Window) Newest() time.Time {
	if back := w.order.Back(); back != nil {
		return back.Value.(seen).at
	}
	return time.Time{}
}

// Recent returns up to n keys, the newest first.
func (w *Window) Recent(n int) []string {
	var keys []string
	for e := w.order.Back(); e != nil && len(keys) < n; e = e.Prev() {
		keys = append(keys, e.Value.(seen).key)
	}
	return keys
}

package behaviour

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestParseLevel(t *testing.T) {
	for s, want := range map[string]bool{"low": true, "normal": true, "high": true, "": false, "High": false, "max": false} {
		if l, ok := ParseLevel(s); ok != want || ok && string(l) != s {
			t.Errorf("ParseLevel(%q) = %q, %v, want %v", s, l, ok, want)
		}
	}
	if For("max") != For(Normal) {
		t.Error("an unknown level has other thresholds than Normal")
	}
}

func TestQuiet(t *testing.T) {
	for level, n := range map[Level]int{Low: 1, Normal: 3, High: 8} {
		th := For(level)
		if !Quiet(nil, th) || !Quiet([]int{0, n, n, 1}, th) {
			t.Errorf("%s: %d new domains a day are not quiet", level, n)
		}
		if Quiet([]int{0, n + 1, 0}, th) {
			t.Errorf("%s: a day with %d new domains is quiet", level, n+1)
		}
	}
}

// calls returns a time for start and one after each interval, the intervals repeated until there are n times.
func calls(n int, intervals ...time.Duration) []time.Time {
	times := []time.Time{start}
	for i := range n - 1 {
		times = append(times, times[i].Add(intervals[i%len(intervals)]))
	}
	return times
}

func TestBeacon(t *testing.T) {
	const s, m = time.Second, time.Minute
	// around returns two intervals whose variation is exactly percent when both occur equally often.
	around := func(mean time.Duration, percent int) []time.Duration {
		off := mean * time.Duration(percent) / 100
		return []time.Duration{mean - off, mean + off}
	}
	for _, c := range []struct {
		name  string
		times []time.Time
		want  []Level
	}{
		{"none", nil, nil},
		{"one", calls(1, m), nil},
		{"24 calls", calls(24, 10*m), []Level{Low, Normal, High}},
		{"23 calls", calls(23, 10*m), []Level{Normal, High}},
		{"12 calls", calls(12, 20*m), []Level{Normal, High}},
		{"11 calls", calls(11, 20*m), []Level{High}},
		{"8 calls", calls(8, 20*m), []Level{High}},
		{"7 calls", calls(7, 30*m), nil},
		{"variation 5 %", calls(25, around(10*m, 5)...), []Level{Low, Normal, High}},
		{"variation 6 %", calls(25, around(10*m, 6)...), []Level{Normal, High}},
		{"variation 10 %", calls(25, around(10*m, 10)...), []Level{Normal, High}},
		{"variation 11 %", calls(25, around(10*m, 11)...), []Level{High}},
		{"variation 20 %", calls(25, around(10*m, 20)...), []Level{High}},
		{"variation 21 %", calls(25, around(10*m, 21)...), nil},
		{"exactly 2 h", calls(25, 5*m), []Level{Low, Normal, High}},
		{"just below 2 h", calls(25, 5*m-s), nil},
		{"every 30 s", calls(300, 30*s), []Level{Low, Normal, High}},
		{"every 29 s", calls(300, 29*s), nil},
		{"every hour", calls(25, time.Hour), []Level{Low, Normal, High}},
		{"slower than every hour", calls(25, time.Hour+s), nil},
		{"jittered program", calls(30, 598*s, 611*s, 604*s, 590*s, 607*s, 595*s, 601*s), []Level{Low, Normal, High}},
		{"human", calls(40, 40*s, 3*m, 12*s, 27*m, 95*s, 8*m, 5*s, 51*m, 4*m), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, level := range []Level{Low, Normal, High} {
				if _, ok := Beacon(c.times, For(level)); ok != slices.Contains(c.want, level) {
					t.Errorf("%s: beacon = %v", level, ok)
				}
			}
		})
	}
}

func TestBeacon_result(t *testing.T) {
	// 12 intervals: 6 of 9 min, 6 of 11 min.
	want := BeaconResult{Count: 13, Interval: 10 * time.Minute, Span: 2 * time.Hour}
	times := calls(13, 9*time.Minute, 11*time.Minute)
	if got, ok := Beacon(times, For(Normal)); !ok || got != want {
		t.Errorf("got %+v, %v, want %+v", got, ok, want)
	}

	slices.Reverse(times)
	times[2], times[7] = times[7], times[2]
	before := slices.Clone(times)
	if got, ok := Beacon(times, For(Normal)); !ok || got != want {
		t.Errorf("unsorted: got %+v, %v, want %+v", got, ok, want)
	}
	if !slices.Equal(times, before) {
		t.Error("the caller's times were reordered")
	}
}

func TestBeacon_afterASilence(t *testing.T) {
	const m = time.Minute
	// nightly returns calls at the intervals within 16 h a day and none in the other 8, for a week.
	nightly := func(intervals ...time.Duration) []time.Time {
		var times []time.Time
		for d := range 7 {
			morning := start.Add(time.Duration(d) * 24 * time.Hour)
			for i, at := 0, morning; at.Sub(morning) < 16*time.Hour; i++ {
				times = append(times, at)
				at = at.Add(intervals[i%len(intervals)])
			}
		}
		return times
	}
	// found returns after how many calls a beacon was found first, 0 for never.
	found := func(times []time.Time, l Level) int {
		for n := range times {
			if _, ok := Beacon(times[:n+1], For(l)); ok {
				return n + 1
			}
		}
		return 0
	}
	hourly := nightly(time.Hour)
	// First seen in the evening, 6 calls before the first night.
	if n := found(hourly[10:], Normal); n != 12 {
		t.Errorf("hourly with silent nights found after %d calls, want 12", n)
	}
	// Whatever the hour of the first call, even the last one before the night.
	for first := range 16 {
		times := hourly[first:]
		n := found(times, Low)
		// One call more where a night leaves a single call, which is no run.
		if n < 24 || n > 25 || times[n-1].Sub(times[0]) > 48*time.Hour {
			t.Errorf("low, first call at hour %d: found after %d calls", first, n)
		}
	}
	// The nights are not part of the span.
	want := BeaconResult{Count: 7 * 16, Interval: time.Hour, Span: 7 * 15 * time.Hour}
	if got, ok := Beacon(hourly, For(Normal)); !ok || got != want {
		t.Errorf("got %+v, %v, want %+v", got, ok, want)
	}
	// 10 calls within 54 min, three times a day: the third call of the third run completes 2 h.
	if n := found(nightly(append(slices.Repeat([]time.Duration{6 * m}, 9), 5*time.Hour)...), High); n != 23 {
		t.Errorf("short runs found after %d calls, want 23", n)
	}
	// 13 calls, a gap, 13 calls: only a gap of more than 3 intervals parts them.
	for gap, want := range map[time.Duration]bool{30 * m: false, 31 * m: true} {
		intervals := append(slices.Repeat([]time.Duration{10 * m}, 12), gap)
		if _, ok := Beacon(calls(26, intervals...), For(Normal)); ok != want {
			t.Errorf("after a gap of %v: beacon = %v", gap, ok)
		}
	}
	human := nightly(40*time.Second, 3*m, 12*time.Second, 27*m, 95*time.Second, 8*m, 5*time.Second, 51*m, 4*m)
	for _, l := range []Level{Low, Normal, High} {
		if n := found(human, l); n != 0 {
			t.Errorf("%s: human traffic is a beacon after %d calls", l, n)
		}
	}
}

func TestBeacon_rhythm(t *testing.T) {
	const s, m = time.Second, time.Minute
	type run struct {
		n        int
		interval time.Duration
	}
	for _, c := range []struct {
		name string
		runs []run // 8 h apart
		want int   // calls at Low, 0 for no beacon
	}{
		{"one run", []run{{24, 10 * m}}, 24},
		{"same rhythm", []run{{13, 10 * m}, {13, 10 * m}}, 26},
		{"5 % slower before", []run{{13, 630 * s}, {13, 10 * m}}, 26},
		{"5 % faster before", []run{{13, 570 * s}, {13, 10 * m}}, 26},
		{"6 % slower before", []run{{13, 636 * s}, {13, 10 * m}}, 0},
		{"another rhythm", []run{{13, 20 * m}, {13, 10 * m}}, 0},
		{"another rhythm between", []run{{13, 10 * m}, {13, 20 * m}, {13, 10 * m}}, 26},
		{"another rhythm last", []run{{30, 10 * m}, {5, 20 * m}}, 0},
		{"single call between", []run{{13, 10 * m}, {1, 0}, {13, 10 * m}}, 26},
		{"single call last", []run{{24, 10 * m}, {1, 0}}, 24},
	} {
		var times []time.Time
		at := start
		for _, r := range c.runs {
			for i := range r.n {
				times = append(times, at.Add(time.Duration(i)*r.interval))
			}
			at = times[len(times)-1].Add(8 * time.Hour)
		}
		if got, ok := Beacon(times, For(Low)); ok != (c.want > 0) || got.Count != c.want {
			t.Errorf("%s: got %+v, %v, want %d calls", c.name, got, ok, c.want)
		}
	}
}

func TestBeacon_irregularRunBefore(t *testing.T) {
	const m = time.Minute
	// 15 calls every 10 minutes, but for two intervals of 25.
	intervals := slices.Repeat([]time.Duration{10 * m}, 14)
	intervals[4], intervals[9] = 25*m, 25*m
	irregular := calls(15, intervals...)
	// then returns the times and n more calls every 10 minutes, after 9 silent hours.
	then := func(times []time.Time, n int) []time.Time {
		at := times[len(times)-1].Add(9 * time.Hour)
		times = slices.Clone(times)
		for i := range n {
			times = append(times, at.Add(time.Duration(i)*10*m))
		}
		return times
	}
	// 12 calls take only 110 minutes, the 13th completes 2 h.
	for n := 1; n <= 30; n++ {
		got, ok := Beacon(then(irregular, n), For(Normal))
		if ok != (n >= 13) || ok && got.Count != n {
			t.Errorf("%d calls: got %+v, %v", n, got, ok)
		}
	}
	// Too few by themselves: only a regular run helps out.
	if got, ok := Beacon(then(then(calls(8, 10*m), 8), 8), For(Normal)); !ok || got.Count != 24 {
		t.Errorf("after regular runs: got %+v, %v", got, ok)
	}
	if got, ok := Beacon(then(irregular, 8), For(Normal)); ok {
		t.Errorf("after an irregular run: got %+v", got)
	}
	mixed := then(irregular, 8)
	if got, ok := Beacon(then(mixed, 8), For(Normal)); !ok || got.Count != 16 {
		t.Errorf("after both: got %+v, %v", got, ok)
	}
}

func TestBeacon_pairs(t *testing.T) {
	// runs returns runs of that many calls each, 30 minutes apart, with 12 hours between the runs.
	runs := func(lengths ...int) []time.Time {
		var times []time.Time
		at := start
		for _, n := range lengths {
			for range n {
				times = append(times, at)
				at = at.Add(30 * time.Minute)
			}
			at = times[len(times)-1].Add(12 * time.Hour)
		}
		return times
	}
	// 12 pairs are enough calls for Low as well.
	for _, pairs := range []int{6, 12} {
		for _, level := range []Level{Low, Normal, High} {
			if got, ok := Beacon(runs(slices.Repeat([]int{2}, pairs)...), For(level)); ok {
				t.Errorf("%s: %d pairs are a beacon: %+v", level, pairs, got)
			}
		}
	}
	if got, ok := Beacon(runs(2, 2, 2, 2, 2, 3), For(Normal)); ok {
		t.Errorf("pairs and a run of three calls are a beacon: %+v", got)
	}
	// Known gap: a single run of four calls in the same rhythm makes the pairs count, wherever it stands.
	for _, lengths := range [][]int{{2, 2, 2, 2, 4}, {4, 2, 2, 2, 2}} {
		if got, ok := Beacon(runs(lengths...), For(Normal)); !ok || got.Count != 12 {
			t.Errorf("runs of %v calls: got %+v, %v, want 12 calls", lengths, got, ok)
		}
	}
}

func TestBeacon_merge(t *testing.T) {
	regular := calls(13, 10*time.Minute)
	with := func(offsets ...time.Duration) []time.Time {
		times := slices.Clone(regular)
		for _, at := range regular {
			for _, o := range offsets {
				times = append(times, at.Add(o))
			}
		}
		return times
	}
	// A and AAAA of one call, the second up to 2 s later.
	if got, ok := Beacon(with(10*time.Millisecond, 2*time.Second), For(Normal)); !ok || got.Count != 13 {
		t.Errorf("within 2 s: got %+v, %v, want 13 calls", got, ok)
	}
	if _, ok := Beacon(with(2*time.Second+time.Millisecond), For(Normal)); ok {
		t.Error("queries more than 2 s apart were merged")
	}
	// Measured from the kept query, not from the one just merged: 1.5 s and 3 s do not chain.
	if _, ok := Beacon(with(1500*time.Millisecond, 3*time.Second), For(Normal)); ok {
		t.Error("a chain of close queries was merged into one")
	}
	if _, ok := Beacon(slices.Repeat([]time.Time{start}, 50), For(High)); ok {
		t.Error("one instant is a beacon")
	}
}

func TestNXBurst(t *testing.T) {
	for level, n := range map[Level]int{Low: 60, Normal: 30, High: 15} {
		if NXBurst(n-1, For(level)) || !NXBurst(n, For(level)) {
			t.Errorf("%s: the threshold is not %d", level, n)
		}
	}
}

func TestLookupData(t *testing.T) {
	for level, n := range map[Level]int{Low: 100, Normal: 40, High: 15} {
		if LookupData(n-1, For(level)) || !LookupData(n, For(level)) {
			t.Errorf("%s: the threshold is not %d", level, n)
		}
	}
}

func TestDataLabel(t *testing.T) {
	for _, c := range []struct {
		name, prefix string
		want         bool
	}{
		{"hex", "9f86d081884c7d659a2feaa0c55ad015", true},
		{"base32", "mfrggzdfmztwq2lknnwg23tpobyxe43u", true},
		{"spread over labels", "mfrggzdfmztw.q2lknnwg23tp", true},
		{"24 characters", "abcdefghijklmnopqrstuvwx", true},
		{"23 characters", "abcdefghijklmnopqrstuvw", false},
		{"23 characters and a dot", "abcdefghijkl.mnopqrstuvw", false},
		{"readable", "www", false},
		{"long, few letters", "test-test-test-test-test-test", false},
		// 8 letters 3 times each are 3 bits.
		{"too regular", strings.Repeat("abcdefgh", 3), false},
		{"3 bits of hex", strings.Repeat("01234567", 3), true},
		{"3 bits of upper case hex", strings.Repeat("89ABCDEF", 3), true},
		{"3 bits of hex over labels", "012345670123.456701234567", true},
		{"3 bits and one letter beyond hex", strings.Repeat("01234567", 3) + "g", false},
		{"23 hex digits", "9f86d081884c7d659a2feaa", false},
		{"hex, mostly one digit", "00000000000000000000a1b2", false},
	} {
		if got := DataLabel(c.prefix+".example.com", "example.com"); got != c.want {
			t.Errorf("%s: DataLabel = %v, entropy %.2f", c.name, got, Entropy(strings.ReplaceAll(c.prefix, ".", "")))
		}
	}
	if DataLabel("abcdefghijklmnopqrstuvwxyz.com", "abcdefghijklmnopqrstuvwxyz.com") {
		t.Error("the registrable domain itself counts as data")
	}
}

func TestDataLabel_randomHex(t *testing.T) {
	const labels = 10_000
	rnd := rand.New(rand.NewPCG(1, 2))
	passed := 0
	for range labels {
		label := make([]byte, 24)
		for i := range label {
			label[i] = "0123456789abcdef"[rnd.IntN(16)]
		}
		if DataLabel(string(label)+".example.com", "example.com") {
			passed++
		}
	}
	if passed < labels*99/100 {
		t.Errorf("%d of %d random hex labels count as data, want 99 %%", passed, labels)
	}
}

func TestYoung(t *testing.T) {
	for level, days := range map[Level]int{Low: 14, Normal: 30, High: 90} {
		th := For(level)
		limit := start.Add(-time.Duration(days) * 24 * time.Hour)
		if Young(limit, start, th) || !Young(limit.Add(time.Second), start, th) {
			t.Errorf("%s: the limit is not %d days", level, days)
		}
		if !Young(start, start, th) || Young(start.Add(time.Second), start, th) {
			t.Errorf("%s: a domain is young from its registration on, not before", level)
		}
		if Young(time.Time{}, start, th) {
			t.Errorf("%s: no date is young", level)
		}
	}
}

func TestEscalates(t *testing.T) {
	for _, c := range []struct {
		kinds []string
		want  []Level
	}{
		{nil, nil},
		{[]string{"beacon"}, nil},
		{[]string{"beacon", "beacon"}, []Level{High}},
		{[]string{"beacon", "beacon", "beacon"}, []Level{High}},
		{[]string{"new_destination", "young_destination"}, []Level{Low, Normal, High}},
		{[]string{"beacon", "nx_burst"}, []Level{Normal, High}},
		{[]string{"beacon", "nx_burst", "beacon"}, []Level{Normal, High}},
		{[]string{"beacon", "nx_burst", "lookup_data"}, []Level{Low, Normal, High}},
		{[]string{"beacon", "bypass", "bypass"}, nil},
		{[]string{"bypass", "beacon", "nx_burst"}, []Level{Normal, High}},
		{[]string{"beacon", "vpn", "bypass"}, nil},
	} {
		for _, level := range []Level{Low, Normal, High} {
			if got := Escalates(c.kinds, For(level)); got != slices.Contains(c.want, level) {
				t.Errorf("%s: Escalates(%v) = %v", level, c.kinds, got)
			}
		}
	}
}

func TestWindow(t *testing.T) {
	w := NewWindow(NXBurstWindow)
	if !w.Newest().IsZero() || w.Recent(3) != nil {
		t.Error("a new window is not empty")
	}
	for i, c := range []struct {
		key  string
		at   time.Duration
		want int
	}{
		{"a", 0, 1},
		{"a", time.Minute, 1}, // seen again: a counts until 11 min
		{"b", 3 * time.Minute, 2},
		{"c", 2 * time.Minute, 3},  // late
		{"b", time.Minute, 3},      // late and known: b keeps its newer time
		{"d", -8 * time.Minute, 3}, // older than the window
		{"e", 11 * time.Minute, 4}, // a is exactly as old as the window
		{"f", 12*time.Minute + 1, 3},
		{"g", 13 * time.Minute, 4},
		{"h", time.Hour, 1},
	} {
		if got := w.Add(c.key, start.Add(c.at)); got != c.want {
			t.Fatalf("step %d, %s at %v: %d keys, want %d", i, c.key, c.at, got, c.want)
		}
		if len(w.byKey) != w.order.Len() {
			t.Fatalf("step %d: %d keys indexed, %d in order", i, len(w.byKey), w.order.Len())
		}
	}
	if got := w.Newest(); !got.Equal(start.Add(time.Hour)) {
		t.Errorf("Newest = %v", got)
	}
}

func TestWindow_recent(t *testing.T) {
	w := NewWindow(time.Hour)
	w.Add("a", start)
	w.Add("c", start.Add(2*time.Second))
	w.Add("b", start.Add(time.Second))
	if got := w.Recent(2); !slices.Equal(got, []string{"c", "b"}) {
		t.Errorf("Recent(2) = %v", got)
	}
	if got := w.Recent(9); !slices.Equal(got, []string{"c", "b", "a"}) {
		t.Errorf("Recent(9) = %v", got)
	}
}

func TestWindow_cap(t *testing.T) {
	w := NewWindow(time.Hour)
	for i := range windowCap + 10 {
		if got, want := w.Add(strconv.Itoa(i), start.Add(time.Duration(i))), min(i+1, windowCap); got != want {
			t.Fatalf("key %d: %d keys, want %d", i, got, want)
		}
	}
	if len(w.byKey) != windowCap {
		t.Errorf("%d keys in memory, want %d", len(w.byKey), windowCap)
	}
	if _, ok := w.byKey["9"]; ok {
		t.Error("the oldest keys were not the ones to go")
	}
	if _, ok := w.byKey["10"]; !ok {
		t.Error("more than the oldest keys went")
	}
}

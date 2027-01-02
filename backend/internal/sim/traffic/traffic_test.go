package traffic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/sim/world"
)

// question is one recorded Ask.
type question struct {
	at    time.Duration // since the start of the run
	from  netip.Addr
	name  string
	qtype uint16
	tcp   bool
}

// event is something that happened to an address.
type event struct {
	what string // join, heard, ask or log
	at   time.Duration
	addr netip.Addr // the zero Addr of log
	mac  string     // of heard
}

// recorder is an Asker and a network without one, and the log of the run.
type recorder struct {
	start   time.Time
	err     error                                   // the answer to every question
	latency time.Duration                           // until the answer
	refuse  func(what string, addr netip.Addr) bool // the joins and heards that fail

	mu        sync.Mutex
	questions []question
	events    []event
	lines     []string
}

func (r *recorder) Ask(ctx context.Context, from netip.Addr, name string, qtype uint16, tcp bool) (int, error) {
	r.mu.Lock()
	at := time.Since(r.start)
	r.questions = append(r.questions, question{at, from, name, qtype, tcp})
	r.events = append(r.events, event{what: "ask", at: at, addr: from})
	r.mu.Unlock()
	if r.latency > 0 {
		pause(ctx, r.latency)
	}
	return dns.RcodeSuccess, r.err
}

func (r *recorder) happened(what string, addr netip.Addr, mac string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event{what, time.Since(r.start), addr, mac})
	if r.refuse != nil && r.refuse(what, addr) {
		return errors.New("refused")
	}
	return nil
}

func (r *recorder) join(addr netip.Addr) error { return r.happened("join", addr, "") }

func (r *recorder) heard(addr netip.Addr, mac string) error { return r.happened("heard", addr, mac) }

func (r *recorder) logf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
	r.events = append(r.events, event{what: "log", at: time.Since(r.start)})
}

// asked returns the questions for which match is true, in the order they came.
func (r *recorder) asked(match func(question) bool) []question {
	var found []question
	for _, q := range r.questions {
		if match(q) {
			found = append(found, q)
		}
	}
	return found
}

func (r *recorder) askedFor(names ...string) []question {
	return r.asked(func(q question) bool { return slices.Contains(names, q.name) })
}

func (r *recorder) askedFrom(addrs ...netip.Addr) []question {
	return r.asked(func(q question) bool { return slices.Contains(addrs, q.from) })
}

// eventsOf returns what happened to the addresses, in order.
func (r *recorder) eventsOf(addrs ...netip.Addr) []event {
	var found []event
	for _, e := range r.events {
		if slices.Contains(addrs, e.addr) {
			found = append(found, e)
		}
	}
	return found
}

// logged returns the lines that begin with prefix.
func (r *recorder) logged(prefix string) []string {
	var found []string
	for _, line := range r.lines {
		if strings.HasPrefix(line, prefix) {
			found = append(found, line)
		}
	}
	return found
}

// run runs o for a time on a fake clock. The recorder is its log and, where o brings nothing of its own, its asker
// and its network.
func (r *recorder) run(t *testing.T, o Options, lasts time.Duration) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r.start = time.Now()
		o.Logf = r.logf
		if o.Asker == nil {
			o.Asker = r
		}
		if o.Join == nil {
			o.Join = r.join
		}
		if o.Heard == nil {
			o.Heard = r.heard
		}
		ended := make(chan error, 1)
		go func() { ended <- Run(ctx, o) }()
		time.Sleep(lasts)
		cancel()
		if err := <-ended; err != nil {
			t.Errorf("Run = %v", err)
		}
	})
}

// record is run with a new recorder.
func record(t *testing.T, o Options, lasts time.Duration) *recorder {
	t.Helper()
	rec := &recorder{}
	rec.run(t, o, lasts)
	return rec
}

func newWorld(t *testing.T) *world.World {
	t.Helper()
	w, err := world.New(1, 10)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// owners returns whose address is whose, with more temporary ones than any test takes.
func owners(w *world.World) map[netip.Addr]*world.Device {
	of := map[netip.Addr]*world.Device{}
	for _, d := range slices.Concat(w.All(), []*world.Device{w.Guest}, w.Twins, world.Unnamed) {
		for _, addr := range d.Addrs() {
			of[addr] = d
		}
		of[d.Border()] = d
		if d.Apple {
			for n := range 30 {
				of[d.Temp(n)] = d
			}
		}
	}
	return of
}

// wantOnce checks that the laptop asked every name exactly once, in the time from..to.
func wantOnce(t *testing.T, w *world.World, got []question, names []string, from, to time.Duration) {
	t.Helper()
	if len(got) != len(names) {
		t.Fatalf("%d questions, want %d", len(got), len(names))
	}
	seen := map[string]bool{}
	for _, q := range got {
		if seen[q.name] || q.from != w.Laptop().V4 || q.qtype != dns.TypeA || q.at < from || q.at > to {
			t.Errorf("unexpected question at %s from %s: %s", q.at, q.from, q.name)
		}
		seen[q.name] = true
	}
}

func TestRun_scenarios(t *testing.T) {
	w := newWorld(t)
	s := w.Scenarios
	of := owners(w)
	// The seconds at the end: no scenario has a step at the very moment the run ends.
	rec := record(t, Options{World: w, Scenarios: DefaultScenarios(), Seed: 1}, 150*time.Minute+15*time.Second)

	t.Run("beacon", func(t *testing.T) {
		got := rec.askedFor(s.Beacon)
		if len(got) < 25 {
			t.Fatalf("%d questions, want at least 25", len(got))
		}
		if got[0].at != 10*time.Second {
			t.Errorf("first at %s", got[0].at)
		}
		var jitter bool
		for i, q := range got {
			if q.from != w.TV().V4 || q.qtype != dns.TypeA || q.tcp {
				t.Errorf("asked by %s, type %d, tcp %v", q.from, q.qtype, q.tcp)
			}
			if i == 0 {
				continue
			}
			off := q.at - got[i-1].at - 5*time.Minute
			if off.Abs() > 2*time.Second {
				t.Errorf("gap off by %s", off)
			}
			jitter = jitter || off != 0
		}
		if !jitter {
			t.Error("no jitter")
		}
	})
	t.Run("repeated", func(t *testing.T) {
		got := rec.askedFor(s.Threat)
		banned := question{at: 103 * time.Second, from: w.Outcast().V4, name: s.Threat, qtype: dns.TypeA}
		if i := slices.Index(got, banned); i < 0 {
			t.Error("the banned device did not ask")
		} else {
			got = slices.Delete(got, i, i+1)
		}
		if len(got) != 75 {
			t.Errorf("%d questions, want 75", len(got))
		}
		for i, q := range got {
			want := 30*time.Second + time.Duration(i)*2*time.Minute
			if q.at != want || q.from != w.Phone().V4 || q.qtype != dns.TypeA {
				t.Errorf("question %d at %s from %s, want %s", i, q.at, q.from, want)
			}
		}
	})
	t.Run("only the TV has a beacon", func(t *testing.T) {
		type call struct {
			from   *world.Device
			domain string
		}
		calls := map[call][]time.Time{}
		for _, q := range rec.questions {
			from := of[q.from]
			// The product's detectors never see what a list blocks: the threat repeats in a rhythm too. The rhythm of
			// a check-in is a habit the product learned from the history.
			if slices.Contains(w.ThreatNames, q.name) || slices.Contains(w.AdNames, q.name) || q.name == from.CheckIn {
				continue
			}
			// Local names and probes have none.
			if domain, ok := behaviour.Registrable(q.name); ok {
				c := call{from, domain}
				calls[c] = append(calls[c], rec.start.Add(q.at))
			}
		}
		domain, _ := behaviour.Registrable(s.Beacon)
		for c, times := range calls {
			want := c == call{w.TV(), domain}
			if b, got := behaviour.Beacon(times, behaviour.For(behaviour.Normal)); got != want {
				t.Errorf("%s and %s: beacon %v (%+v), want %v", c.from.Name, c.domain, got, b, want)
			}
		}
		if len(calls[call{w.TV(), domain}]) == 0 {
			t.Error("the TV never asked for its beacon")
		}
	})
	t.Run("once", func(t *testing.T) {
		got := rec.askedFor(s.NewDestination)
		if len(got) != 1 || got[0].at != time.Minute || got[0].from != w.Sensor().V4 || got[0].qtype != dns.TypeA {
			t.Errorf("new destination: %+v, want one question of the sensor after a minute", got)
		}
		wantOnce(t, w, rec.askedFor(s.NXDomains...), s.NXDomains, 90*time.Second, 270*time.Second)
		wantOnce(t, w, rec.askedFor(s.LookupNames...), s.LookupNames, 120*time.Second, 300*time.Second)
	})
	t.Run("a single time", func(t *testing.T) {
		for name, want := range map[string]question{
			world.PrivateRelay:  {at: 25 * time.Second, from: w.Phone().V4},
			world.OtherResolver: {at: 25 * time.Second, from: w.Kid().V4},
			world.VPN:           {at: 28 * time.Second, from: w.Laptop().V4},

			world.BlockedService: {at: 35 * time.Second, from: w.Kid().V4},
			world.Rebind:         {at: 37 * time.Second, from: w.Laptop().V4},
			s.Frozen:             {at: 73 * time.Second, from: w.TV().V4},
		} {
			want.name, want.qtype = name, dns.TypeA
			if got := rec.askedFor(name); !slices.Equal(got, []question{want}) {
				t.Errorf("%s: %+v, want %+v", name, got, want)
			}
		}
	})
	t.Run("earlier", func(t *testing.T) {
		_, domain := w.Earlier()
		if got := rec.asked(func(q question) bool { return behaviour.Under(q.name, []string{domain}) }); len(got) != 0 {
			t.Errorf("%s asked for live: %+v", domain, got)
		}
	})
	t.Run("listed", func(t *testing.T) {
		for _, name := range []string{world.ListedResolver, world.ListedEngine} {
			asked := map[netip.Addr]int{}
			for _, q := range rec.askedFor(name) {
				asked[q.from]++
			}
			kid, phone := asked[w.Kid().V4], asked[w.Phone().V4]
			if len(asked) != 2 || kid < 2 || phone != kid {
				t.Errorf("%s: asked %v, want it again and again from the kid's device and the phone", name, asked)
			}
		}
	})
	t.Run("safe search", func(t *testing.T) {
		names := w.Search()
		asked := map[string]map[uint16]int{}
		for _, q := range rec.askedFor(names...) {
			if q.from != w.Kid().V4 {
				t.Errorf("%s asked by %s, want the kid's device only", q.name, q.from)
			}
			if asked[q.name] == nil {
				asked[q.name] = map[uint16]int{}
			}
			asked[q.name][q.qtype]++
		}
		for i, name := range names {
			n := asked[name]
			if n[dns.TypeA] < 2 || n[dns.TypeAAAA] != n[dns.TypeA] {
				t.Errorf("%s: asked %v, want A and AAAA again and again", name, n)
			}
			if https := n[dns.TypeHTTPS] > 0; https != (i == 0) {
				t.Errorf("%s: HTTPS asked %v, want it for the first name only", name, https)
			}
		}
	})
	t.Run("quiet devices", func(t *testing.T) {
		for _, q := range rec.asked(func(q question) bool { return of[q.from].Quiet }) {
			d := of[q.from]
			if !slices.Contains(d.Names, q.name) && (d != w.Sensor() || q.name != s.NewDestination) &&
				(d != w.Outcast() || q.name != s.Threat) {
				t.Errorf("%s asked %s", d.Name, q.name)
			}
		}
	})
	t.Run("ads", func(t *testing.T) {
		ads := rec.askedFor(w.AdNames...)
		all := rec.asked(func(q question) bool { return !of[q.from].Quiet })
		if share := float64(len(ads)) / float64(len(all)); share < 0.05 || share > 0.11 {
			t.Errorf("share of ads %.3f, want about 0.08", share)
		}
	})
	t.Run("log", func(t *testing.T) {
		phone := fmt.Sprintf("threat: %s (%s) asks %s: expect ", w.Phone().Name, w.Phone().V4, s.Threat)
		if got := rec.logged(phone); len(got) != 1 {
			t.Errorf("%d lines %q, want 1 in %q", len(got), phone, rec.lines)
		}
		for scenario, want := range map[string]int{
			Ads: 1, Threat: 1, NewDestination: 1, NXBurst: 2, LookupData: 2, Beacon: 1, Rotate: 15, Guest: 1,
			SafeSearch: 1, Lookback: 1, Freeze: 1, Ban: 1, Bypass: 2, Listed: 2, Service: 1, VPN: 1,
			Rebind: 1, Border: 3, Twins: 2, Unnamed: 2, Flood: 0, "failed": 0,
		} {
			if got := rec.logged(scenario + ":"); len(got) != want {
				t.Errorf("%s: logged %q, want %d lines", scenario, got, want)
			}
		}
	})
}

func TestRun_freeze(t *testing.T) {
	w := newWorld(t)
	tv := w.TV()
	for _, refused := range []error{nil, errors.New("still learning")} {
		rec := &recorder{}
		var frozen []*world.Device
		var before int // questions for the new domain
		rec.run(t, Options{World: w, Scenarios: []string{Beacon, Freeze}, Seed: 1, Freeze: func(d *world.Device) error {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			frozen, before = append(frozen, d), len(rec.askedFor(w.Scenarios.Frozen))
			if len(rec.askedFor(w.Scenarios.Beacon)) == 0 {
				t.Error("frozen before the beacon's domain is known")
			}
			own := question{at: 70 * time.Second, from: tv.V4, name: tv.Names[0], qtype: dns.TypeA}
			if !slices.Contains(rec.questions, own) {
				t.Error("frozen before the TV asked for a name of its own")
			}
			return refused
		}}, 2*time.Hour)
		if !slices.Equal(frozen, []*world.Device{tv}) || before != 0 {
			t.Errorf("frozen %v after %d questions, want the TV before the first", frozen, before)
		}
		want, line := 1, " asks "
		if refused != nil {
			want, line = 0, "stopped, "
		}
		if got := rec.askedFor(w.Scenarios.Frozen); len(got) != want {
			t.Errorf("%v: %d questions, want %d", refused, len(got), want)
		}
		if got := rec.logged(Freeze); len(got) != 1 || !strings.Contains(got[0], line) {
			t.Errorf("%v: logged %q", refused, got)
		}
		// Each would be another frozen signal.
		for _, q := range rec.askedFrom(tv.Addrs()...) {
			_, ok := behaviour.Registrable(q.name)
			if ok && !w.Exists(q.name) && !behaviour.Under(q.name, []string{world.LocalDomain}) {
				t.Errorf("the TV asked for %s, which does not exist", q.name)
			}
		}
	}
}

// In a small world the TV is the kid's device too: frozen, it could not search.
func TestRun_freezeLeftOut(t *testing.T) {
	w, err := world.New(1, 4)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		scenarios []string
		want      int
	}{{[]string{Freeze}, 1}, {[]string{Freeze, SafeSearch}, 0}, {[]string{Freeze, Listed}, 0}} {
		rec := record(t, Options{World: w, Scenarios: c.scenarios, Seed: 1}, 2*time.Minute)
		if got := rec.askedFor(w.Scenarios.Frozen); len(got) != c.want || len(rec.logged(Freeze)) != 1 {
			t.Errorf("%v: %d questions, want %d; logged %q", c.scenarios, len(got), c.want, rec.lines)
		}
	}
}

func TestRun_ban(t *testing.T) {
	w := newWorld(t)
	for _, refused := range []error{nil, errors.New("no MAC")} {
		rec := &recorder{}
		var banned []*world.Device
		rec.run(t, Options{World: w, Scenarios: []string{Ban}, Seed: 1, Ban: func(d *world.Device) error {
			banned = append(banned, d)
			return refused
		}}, 2*time.Minute)
		if !slices.Equal(banned, []*world.Device{w.Outcast()}) {
			t.Errorf("banned %v", banned)
		}
		want := 1
		if refused != nil {
			want = 0
		}
		if got := rec.askedFor(w.Scenarios.Threat); len(got) != want || len(rec.logged(Ban)) != 1 {
			t.Errorf("%v: %d questions, want %d; logged %q", refused, len(got), want, rec.lines)
		}
	}
}

// Each device of the smallest world has a scenario a ban would silence.
func TestRun_banLeftOut(t *testing.T) {
	w, err := world.New(1, 4)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	rec.run(t, Options{World: w, Scenarios: []string{Ban}, Seed: 1, Ban: func(d *world.Device) error {
		t.Errorf("banned %s", d.Name)
		return nil
	}}, 2*time.Minute)
	if got := rec.logged(Ban); len(got) != 1 || !strings.Contains(got[0], "left out") {
		t.Errorf("logged %q", got)
	}
}

func TestRun_lookback(t *testing.T) {
	w := newWorld(t)
	_, domain := w.Earlier()
	var listed []string
	rec := &recorder{}
	rec.run(t, Options{World: w, Scenarios: []string{Lookback}, Seed: 1, ListThreat: func(d string) error {
		listed = append(listed, d)
		return errors.New("no list")
	}}, 2*time.Minute)
	if !slices.Equal(listed, []string{domain}) {
		t.Errorf("listed %v, want %s once", listed, domain)
	}
	if got := rec.logged(Lookback); len(got) != 2 || !strings.Contains(got[0], domain) || !strings.HasSuffix(got[1], "no list") {
		t.Errorf("logged %q, want what to expect and the error", got)
	}
}

// key is what makes a question of the mix unique in a test.
type key struct {
	at    time.Duration
	name  string
	qtype uint16
}

func TestRun_playsTheMix(t *testing.T) {
	const lasts = 150 * time.Minute
	w := newWorld(t)
	of := owners(w)
	// Slower than any gap within a step: were an answer waited for, the times would not be the mix's.
	rec := &recorder{latency: askTimeout}
	rec.run(t, Options{World: w, Scenarios: []string{Ads}, Seed: 1, TempStart: 8, OtherTemp: 6}, lasts)

	got := map[*world.Device]map[key][]netip.Addr{}
	for _, q := range rec.questions {
		d := of[q.from]
		if d == nil {
			t.Fatalf("question from %s, nobody's address", q.from)
		}
		if got[d] == nil {
			got[d] = map[key][]netip.Addr{}
		}
		k := key{q.at, q.name, q.qtype}
		got[d][k] = append(got[d][k], q.from)
	}
	for i, d := range w.All() {
		mix := w.NewMix(d, newRand(1, mixStream+uint64(i)))
		var steps, v6 float64
		asked := 0
		step := mix.Next()
		for at := step.Pause; at < lasts; at += step.Pause {
			var from []netip.Addr
			for _, q := range step.Questions {
				if at+q.After >= lasts {
					continue
				}
				addrs := got[d][key{at + q.After, q.Name, q.Qtype}]
				if len(addrs) == 0 {
					t.Fatalf("%s never asked %s at %s", d.Name, q.Name, at+q.After)
				}
				asked++
				from = append(from, addrs...)
			}
			if len(slices.Compact(from)) != 1 {
				t.Errorf("%s: the step at %s came from %v", d.Name, at, from)
			}
			steps++
			if from[0].Is6() {
				v6++
			}
			step = mix.Next()
		}
		temp := d.Temp(6)
		if d == w.Phone() {
			temp = d.Temp(8)
		}
		if all := rec.askedFrom(append(d.Addrs(), temp)...); len(all) != asked {
			t.Errorf("%s asked %d questions, its mix has %d", d.Name, len(all), asked)
		}
		switch share := v6 / steps; {
		case d.Quiet && share != 0:
			t.Errorf("%s has no IPv6, %.2f of its steps came from it", d.Name, share)
		case !d.Quiet && (share < 0.35 || share > 0.65):
			t.Errorf("%s: %.2f of its steps over IPv6, want about half", d.Name, share)
		}
		if d.Apple && len(rec.askedFrom(d.V6)) != 0 {
			t.Errorf("%s asked from its stable IPv6 address", d.Name)
		}
	}
	tcp := rec.asked(func(q question) bool { return q.tcp })
	if share := float64(len(tcp)) / float64(len(rec.questions)); share < 0.03 || share > 0.07 {
		t.Errorf("share of TCP %.3f, want about 0.05", share)
	}
	if len(rec.logged("failed")) != 0 {
		t.Errorf("logged %q", rec.lines)
	}
}

func TestRun_withoutScenarios(t *testing.T) {
	w := newWorld(t)
	rec := record(t, Options{World: w, Seed: 1}, 150*time.Minute)
	if got := rec.askedFor(w.AdNames...); len(got) != 0 {
		t.Errorf("%d questions for ads, want none", len(got))
	}
	if got := rec.askedFrom(w.Guest.Addrs()...); len(got) != 0 {
		t.Errorf("the guest asked %d questions", len(got))
	}
	for _, q := range rec.questions {
		if q.from.Is6() && owners(w)[q.from] == w.Phone() && q.from != w.Phone().Temp(0) {
			t.Fatalf("the phone asked from %s, want its first temporary address", q.from)
		}
	}
	if len(rec.lines) != 0 {
		t.Errorf("logged %q", rec.lines)
	}
	for _, e := range rec.events {
		if e.what != "ask" {
			t.Errorf("%s of %s", e.what, e.addr)
		}
	}
}

func TestRun_rateIsForTheMixOnly(t *testing.T) {
	w := newWorld(t)
	o := Options{World: w, Scenarios: []string{Threat}, Seed: 1}
	const lasts = 5*time.Hour + time.Minute
	missing := func(q question) bool {
		return !w.Exists(q.name) && q.qtype == dns.TypeA && !strings.HasSuffix(q.name, ".lan")
	}
	count, nx := map[float64]float64{}, map[float64]float64{}
	for _, rate := range []float64{-1, 1, 4} {
		o.Rate = rate
		rec := record(t, o, lasts)
		count[rate], nx[rate] = float64(len(rec.questions)), float64(len(rec.asked(missing)))
		if got := rec.askedFor(w.Scenarios.Threat); len(got) != 151 || got[0].at != 30*time.Second {
			t.Errorf("rate %v: %d questions for the threat, want 151 from 30s on", rate, len(got))
		}
	}
	if count[-1] != count[1] {
		t.Errorf("rate -1 gave %.0f questions, rate 1 %.0f", count[-1], count[1])
	}
	if times := count[4] / count[1]; times < 3.3 || times > 4.7 {
		t.Errorf("rate 4 gave %.1f times the questions of rate 1", times)
	}
	if times := nx[4] / nx[1]; nx[1] == 0 || times < 0.7 || times > 1.4 {
		t.Errorf("rate 4 gave %.1f times the missing names of rate 1 (%.0f), want as many", times, nx[1])
	}
}

func TestRun_rotate(t *testing.T) {
	const (
		first   = 6
		latency = time.Second
	)
	w := newWorld(t)
	phone := w.Phone()
	rec := &recorder{latency: latency}
	rec.run(t, Options{
		World: w, Scenarios: []string{Rotate}, Seed: 1, TempStart: first, Rotate: 20 * time.Minute,
	}, 70*time.Minute)

	for n := 1; n <= 3; n++ {
		addr, at := phone.Temp(first+n), time.Duration(n)*20*time.Minute
		got := rec.eventsOf(addr)
		want := []event{
			{"join", at, addr, ""},
			{"ask", at, addr, ""},
			{"heard", at + latency, addr, phone.MAC}, // after the answer
			{"ask", at + latency + 3*time.Second, addr, ""},
		}
		if len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
			t.Fatalf("rotation %d: %+v, want it to begin with %+v", n, got, want)
		}
		if len(got) == len(want) {
			t.Errorf("rotation %d: the mix never came from the new address", n)
		}
		line := fmt.Sprintf("rotate: %s (%s) asks ", phone.Name, addr)
		if lines := rec.logged(line); len(lines) != 1 ||
			!strings.HasSuffix(lines[0], "expect the same device after the merge") {
			t.Errorf("logged %q, want one line %q", rec.lines, line)
		}
		// A step on its way when the address changes keeps its own.
		over := at + latency + 3*time.Second + latency + 2*time.Second
		for _, q := range rec.askedFrom(phone.Temp(first + n - 1)) {
			if q.at > over {
				t.Errorf("asked from the address before at %s, rotated at %s", q.at, at)
			}
		}
	}
	if got := rec.eventsOf(phone.Temp(first + 4)); len(got) != 0 {
		t.Errorf("a fourth rotation: %+v", got)
	}
	for _, d := range w.All() {
		if d.Apple && d != phone && len(rec.askedFrom(d.Temp(first+1))) != 0 {
			t.Errorf("%s changed its address too", d.Name)
		}
	}
	for _, q := range rec.askedFrom(phone.Temp(first+1), phone.Temp(first+2), phone.Temp(first+3)) {
		if q.at%(20*time.Minute) == 0 && !slices.Contains(phone.Names, q.name) {
			t.Errorf("first asked %s, not a name of the phone", q.name)
		}
	}
}

func TestRun_border(t *testing.T) {
	w := newWorld(t)
	var told []*world.Device
	rec := &recorder{}
	rec.run(t, Options{World: w, Scenarios: []string{Border}, Seed: 1, Border: func(d *world.Device, tell bool) error {
		if tell {
			told = append(told, d)
		}
		return nil
	}}, 10*time.Minute)
	reticent := w.Reticent()
	if reticent == nil || slices.Contains(told, reticent) {
		t.Fatal("no device that keeps its addresses to itself")
	}
	// Enough of its own for homeguard to tell.
	if got := rec.askedFrom(reticent.Border()); len(got) < 20 {
		t.Errorf("%s asked only %d names of %d", reticent.Name, len(got), len(reticent.Names))
	}
	if !slices.Equal(told, []*world.Device{w.Laptop(), w.Kid()}) {
		t.Errorf("told of %d devices", len(told))
	}
	for _, d := range told {
		got := rec.askedFrom(d.Border())
		if len(got) != 2 || got[0].at != 45*time.Second || got[1].at != 45*time.Second+3*time.Minute {
			t.Errorf("%s: %+v, want two questions", d.Name, got)
		}
	}

	rec = &recorder{}
	rec.run(t, Options{World: w, Scenarios: []string{Border}, Seed: 1, Border: func(*world.Device, bool) error {
		return errors.New("refused")
	}}, 10*time.Minute)
	if got := rec.askedFrom(w.Laptop().Border(), w.Kid().Border()); len(got) != 0 {
		t.Errorf("asked from an address that is not there: %+v", got)
	}
}

func TestRun_twins(t *testing.T) {
	w := newWorld(t)
	rec := record(t, Options{World: w, Scenarios: []string{Twins}, Seed: 1}, 30*time.Minute)
	for _, d := range w.Twins {
		got := rec.askedFrom(d.V4)
		// From the start and still after the 10 minutes that tell a new MAC from another device.
		if len(got) < 5 || got[0].at != 0 || got[len(got)-1].at < 15*time.Minute {
			t.Errorf("%s (%s): %+v", d.Name, d.V4, got)
		}
	}
}

func TestRun_unnamed(t *testing.T) {
	rec := record(t, Options{World: newWorld(t), Scenarios: []string{Unnamed}, Seed: 1}, 10*time.Minute)
	for _, d := range world.Unnamed {
		if got := rec.askedFrom(d.V4); len(got) < 2 || got[0].at != 0 || got[0].name != d.Names[0] {
			t.Errorf("%s: %+v", d.V4, got)
		}
	}
}

func TestRun_guest(t *testing.T) {
	w := newWorld(t)
	guest := w.Guest
	rec := record(t, Options{World: w, Scenarios: []string{Guest}, Seed: 1}, 2*time.Hour)

	at := 3 * time.Minute
	got := rec.eventsOf(append(guest.Addrs(), netip.Addr{})...) // the guest's line is the only one
	want := []event{
		{"join", at, guest.V4, ""},
		{"join", at, guest.V6, ""},
		{"heard", at, guest.V4, guest.MAC},
		{"heard", at, guest.V6, guest.MAC},
		{"log", at, netip.Addr{}, ""},
		{"ask", at, guest.V4, ""}, // at once, not with the first step of the mix
		{"ask", at + 3*time.Second, guest.V4, ""},
	}
	if len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
		t.Fatalf("%+v, want it to begin with %+v", got, want)
	}
	if q := rec.askedFrom(guest.V4)[0]; q.qtype != dns.TypeA || !slices.Contains(guest.Names, q.name) {
		t.Errorf("first asked %s, type %d, want an address of a name of the guest", q.name, q.qtype)
	}
	if len(rec.askedFrom(guest.V6)) == 0 {
		t.Errorf("no question from %s", guest.V6)
	}
	if n := len(rec.askedFrom(guest.Addrs()...)); n < 10 {
		t.Errorf("the guest asked %d questions, want its mix after the first two", n)
	}
	line := fmt.Sprintf("guest: %s (%s) asks ", guest.Name, guest.V4)
	if lines := rec.logged(line); len(lines) != 1 ||
		!strings.HasSuffix(lines[0], "expect a new device in the default profile, learning") {
		t.Errorf("logged %q, want one line %q", rec.lines, line)
	}
}

func TestRun_guestKnown(t *testing.T) {
	w := newWorld(t)
	rec := record(t, Options{World: w, Scenarios: []string{Guest}, Seed: 1, GuestKnown: true}, 4*time.Minute)
	if len(rec.lines) != 1 || !strings.HasSuffix(rec.lines[0], "expect the guest from the last run again, no new device") {
		t.Errorf("logged %q, want one line that expects no new device", rec.lines)
	}
}

func TestRun_refusedAddress(t *testing.T) {
	w := newWorld(t)
	next, guest := w.Phone().Temp(1), w.Guest.V6
	for _, c := range []struct {
		what     string
		addr     netip.Addr
		scenario string
		asked    int // questions from the address
	}{
		{"join", next, Rotate, 0},
		{"heard", next, Rotate, 1},
		{"join", guest, Guest, 0},
		{"heard", guest, Guest, 0},
	} {
		t.Run(c.scenario+" "+c.what, func(t *testing.T) {
			rec := &recorder{refuse: func(what string, addr netip.Addr) bool { return what == c.what && addr == c.addr }}
			rec.run(t, Options{World: w, Scenarios: []string{Threat, Rotate, Guest}, Seed: 1}, 61*time.Minute)

			if got := rec.askedFrom(c.addr); len(got) != c.asked {
				t.Errorf("%d questions from the address, want %d", len(got), c.asked)
			}
			stopped := rec.logged(c.scenario + ": stopped")
			if len(stopped) != 1 || !strings.Contains(stopped[0], c.addr.String()) || !strings.HasSuffix(stopped[0], "refused") {
				t.Errorf("logged %q, want that %s stopped", rec.lines, c.scenario)
			}
			rotated, joined := len(rec.eventsOf(w.Phone().Temp(2))) > 0, len(rec.askedFrom(w.Guest.Addrs()...)) > 0
			if rotated != (c.scenario != Rotate) || joined != (c.scenario != Guest) {
				t.Errorf("rotated on %v, guest asked %v: only %s was to stop", rotated, joined, c.scenario)
			}
			if got := rec.askedFor(w.Scenarios.Threat); len(got) != 31 {
				t.Errorf("%d questions for the threat, want 31", len(got))
			}
			late := func(q question) bool { return q.from == w.Phone().Temp(0) && q.at > 30*time.Minute }
			if c.scenario == Rotate && len(rec.asked(late)) == 0 {
				t.Error("the phone does not go on from the address it had")
			}
		})
	}
}

func TestRun_withoutCallbacks(t *testing.T) {
	w := newWorld(t)
	rec := &recorder{}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		rec.start = time.Now()
		if err := Run(ctx, Options{World: w, Asker: rec, Scenarios: []string{Rotate, Guest}, Seed: 1}); err != nil {
			t.Errorf("Run = %v", err)
		}
	})
	if len(rec.askedFrom(w.Phone().Temp(1))) == 0 || len(rec.askedFrom(w.Guest.V4)) == 0 {
		t.Error("no questions from the new address or the guest")
	}
}

// flooder is an Asker that floods, without a network. It answers single questions and forgets them.
type flooder struct {
	err error // of Flood

	from  netip.Addr
	asked int
	names map[string]bool
}

func (*flooder) Ask(context.Context, netip.Addr, string, uint16, bool) (int, error) {
	return dns.RcodeSuccess, nil
}

func (f *flooder) Flood(_ context.Context, from netip.Addr, n int, name func(int) string) (int, error) {
	f.from, f.names = from, map[string]bool{}
	f.asked += n
	for i := range n {
		f.names[name(i)] = true
	}
	return n, f.err
}

func TestRun_flood(t *testing.T) {
	w := newWorld(t)
	f := &flooder{}
	rec := record(t, Options{World: w, Asker: f, Scenarios: []string{Flood}}, 2*time.Minute)
	if f.asked != floodQuestions || f.from != w.Laptop().V4 {
		t.Errorf("%d questions from %v, want %d from the laptop", f.asked, f.from, floodQuestions)
	}
	if len(f.names) != floodNames {
		t.Errorf("%d names, want %d", len(f.names), floodNames)
	}
	for name := range f.names {
		if !strings.HasSuffix(name, "."+w.Scenarios.FloodDomain) {
			t.Fatalf("asked %s", name)
		}
	}
	lines := rec.logged(Flood)
	if len(lines) != 2 || !strings.Contains(lines[0], "rate limit") || !strings.Contains(lines[1], "is done") {
		t.Errorf("logged %q, want the start and the end", lines)
	}
}

func TestRun_floodFails(t *testing.T) {
	f := &flooder{err: errors.New("no route")}
	rec := record(t, Options{World: newWorld(t), Asker: f, Scenarios: []string{Flood}}, 2*time.Minute)
	if lines := rec.logged(Flood); len(lines) != 2 || !strings.HasSuffix(lines[1], "no route") {
		t.Errorf("logged %q, want the start and the error", lines)
	}
}

func TestRun_floodWithoutFlooder(t *testing.T) {
	w := newWorld(t)
	rec := record(t, Options{World: w, Scenarios: []string{Flood}}, 2*time.Minute)
	got := rec.asked(func(q question) bool { return strings.HasSuffix(q.name, "."+w.Scenarios.FloodDomain) })
	names := map[string]bool{}
	for _, q := range got {
		names[q.name] = true
		if q.from != w.Laptop().V4 || q.qtype != dns.TypeA || q.tcp || q.at < floodStart {
			t.Fatalf("unexpected question at %s from %s: %s", q.at, q.from, q.name)
		}
	}
	if len(got) != floodQuestions || len(names) != floodNames {
		t.Errorf("%d questions for %d names, want %d for %d", len(got), len(names), floodQuestions, floodNames)
	}
	if lines := rec.logged(Flood); len(lines) != 2 {
		t.Errorf("logged %q, want the start and the end", lines)
	}
}

func TestRun_goesOnWhenQuestionsFail(t *testing.T) {
	w := newWorld(t)
	rec := &recorder{err: errors.New("no route")}
	rec.run(t, Options{World: w, Scenarios: []string{Beacon}, Seed: 1}, time.Hour)
	if got := rec.askedFor(w.Scenarios.Beacon); len(got) < 11 {
		t.Errorf("%d questions for the beacon, want at least 11", len(got))
	}
	lines := rec.logged("failed questions: ")
	if want := 1 + len(rec.questions)/100; len(lines) != want {
		t.Fatalf("%d lines for %d failures, want %d", len(lines), len(rec.questions), want)
	}
	if !strings.HasPrefix(lines[0], "failed questions: 1,") || !strings.HasSuffix(lines[0], "no route") {
		t.Errorf("first line %q", lines[0])
	}
}

func TestRun_refusesBadOptions(t *testing.T) {
	w := newWorld(t)
	for what, o := range map[string]Options{
		"no world":             {Asker: &recorder{}},
		"no asker":             {World: w},
		"unknown scenario":     {World: w, Asker: &recorder{}, Scenarios: []string{Threat, "storm"}},
		"no temporary address": {World: w, Asker: &recorder{}, TempStart: -1},
		"none of the others":   {World: w, Asker: &recorder{}, OtherTemp: -1},
	} {
		if err := Run(waittest.Context(t), o); err == nil {
			t.Errorf("%s: no error", what)
		}
	}
}

func TestParseScenarios(t *testing.T) {
	byDefault := []string{
		Ads, Threat, NewDestination, NXBurst, LookupData, Beacon, Rotate, Guest, SafeSearch, Lookback, Freeze, Ban,
		Bypass, Listed, Service, VPN, Rebind, Border, Twins, Unnamed, DomainBurst,
	}
	for in, want := range map[string][]string{
		"":                      byDefault,
		"none":                  {},
		"all":                   append(slices.Clone(byDefault), Flood),
		"flood":                 {Flood},
		"rotate,guest":          {Rotate, Guest},
		" threat , ads,threat ": {Threat, Ads},
	} {
		if got, err := ParseScenarios(in); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"storm", "ads,storm", "ads,", "ads,none"} {
		_, err := ParseScenarios(in)
		if err == nil {
			t.Errorf("%q passed", in)
			continue
		}
		for _, name := range allScenarios() {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("%q: the error does not name %s: %v", in, name, err)
			}
		}
	}
}

// localAddr returns addr, and skips the test when this host cannot send from it: Linux owns all of 127.0.0.0/8, other
// systems only 127.0.0.1, and a container may have no IPv6.
func localAddr(t *testing.T, addr string) netip.Addr {
	t.Helper()
	pc, err := net.ListenPacket("udp", net.JoinHostPort(addr, "0"))
	if err != nil {
		t.Skipf("this host has no such source address: %v", err)
	}
	_ = pc.Close()
	return netip.MustParseAddr(addr)
}

// listen serves h on one free port of host, UDP and TCP, and returns its address.
func listen(t *testing.T, host string, h dns.Handler) string {
	t.Helper()
	var (
		pc net.PacketConn
		l  net.Listener
	)
	// The UDP port the kernel picks may be taken on TCP: another try gets another one.
	for try := 0; ; try++ {
		var err error
		if pc, err = net.ListenPacket("udp", net.JoinHostPort(host, "0")); err != nil {
			t.Fatal(err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		_ = pc.Close()
		if try == 20 {
			t.Fatal(err)
		}
	}
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: l, Handler: h}} {
		go func() { _ = s.ActivateAndServe() }()
	}
	t.Cleanup(func() { _ = pc.Close(); _ = l.Close() })
	return pc.LocalAddr().String()
}

// seen is a question at the server.
type seen struct {
	from     string // network and address
	question dns.Question
}

// answer returns a handler that tells got of every question and answers that the name does not exist.
func answer(got chan<- seen) dns.Handler {
	return dns.HandlerFunc(func(rw dns.ResponseWriter, r *dns.Msg) {
		got <- seen{rw.RemoteAddr().Network() + " " + rw.RemoteAddr().String(), r.Question[0]}
		_ = rw.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
	})
}

// askOnce asks from an address and checks what came to the server.
func askOnce(t *testing.T, a Asker, from netip.Addr, qtype uint16, tcp bool, got <-chan seen) {
	t.Helper()
	rcode, err := a.Ask(waittest.Context(t), from, "www.a.example", qtype, tcp)
	if err != nil || rcode != dns.RcodeNameError {
		t.Fatalf("Ask from %s = %d, %v", from, rcode, err)
	}
	s := waittest.Recv(t, "question at the server", got)
	network := "udp "
	if tcp {
		network = "tcp "
	}
	// JoinHostPort puts an IPv6 address in brackets, as the server sees it.
	if want := network + net.JoinHostPort(from.String(), ""); !strings.HasPrefix(s.from, want) {
		t.Errorf("came from %s, want %s", s.from, want)
	}
	if s.question.Name != "www.a.example." || s.question.Qtype != qtype {
		t.Errorf("asked %v", s.question)
	}
}

func TestAsker_sendsFromTheAddress(t *testing.T) {
	one, two, three := localAddr(t, "127.0.0.1"), localAddr(t, "127.0.0.2"), localAddr(t, "127.0.0.3")
	got := make(chan seen, 1)
	a := NewAsker(listen(t, "127.0.0.1", answer(got)), "").(*asker)
	a.timeout = waittest.HangGuard // not to fire on a busy machine
	askOnce(t, a, one, dns.TypeA, false, got)
	askOnce(t, a, two, dns.TypeAAAA, false, got)
	askOnce(t, a, three, dns.TypeHTTPS, false, got)
	askOnce(t, a, two, dns.TypeA, true, got)
}

func TestAsker_picksTheServerByFamily(t *testing.T) {
	v4, v6 := localAddr(t, "127.0.0.1"), localAddr(t, "::1")
	got4, got6 := make(chan seen, 1), make(chan seen, 1)
	a := NewAsker(listen(t, "127.0.0.1", answer(got4)), listen(t, "::1", answer(got6))).(*asker)
	a.timeout = waittest.HangGuard
	askOnce(t, a, v4, dns.TypeA, false, got4)
	askOnce(t, a, v6, dns.TypeA, false, got6)
	askOnce(t, a, v6, dns.TypeA, true, got6)
}

func TestAsker_endsWithTheContext(t *testing.T) {
	asked := make(chan struct{}, 1)
	// Never answers.
	addr := listen(t, "127.0.0.1", dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) { asked <- struct{}{} }))
	// Far above the hang guard: only the context can end the wait.
	a := &asker{server4: addr, timeout: time.Hour}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		_, err := a.Ask(ctx, netip.MustParseAddr("127.0.0.1"), "a.example", dns.TypeA, false)
		ended <- err
	}()
	waittest.Done(t, "question at the server", asked)
	cancel()
	if err := waittest.Recv(t, "end of the question", ended); !errors.Is(err, context.Canceled) {
		t.Errorf("Ask = %v, want canceled", err)
	}
}

func TestAsker_floods(t *testing.T) {
	from := localAddr(t, "127.0.0.2")
	got := make(chan string, 1)
	// Never answers: the flood must not wait for it. What it is asked beyond the first question is dropped.
	addr := listen(t, "127.0.0.1", dns.HandlerFunc(func(rw dns.ResponseWriter, r *dns.Msg) {
		select {
		case got <- rw.RemoteAddr().String() + " " + r.Question[0].Name:
		default:
		}
	}))
	a := &asker{server4: addr, timeout: waittest.HangGuard}
	name := func(int) string { return "1.a.example" }
	const n = 3*floodBurst*floodSockets + 1
	if sent, err := a.Flood(waittest.Context(t), from, n, name); err != nil || sent != n {
		t.Errorf("Flood = %d, %v, want %d", sent, err, n)
	}
	q := waittest.Recv(t, "question at the server", got)
	if !strings.HasPrefix(q, from.String()+":") || !strings.HasSuffix(q, " 1.a.example.") {
		t.Errorf("the server got %s", q)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if sent, err := a.Flood(ctx, from, n, name); err != nil || sent != 0 {
		t.Errorf("Flood after the end = %d, %v, want nothing", sent, err)
	}
}

package traffic

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/sim/world"
)

// Scenario names.
const (
	Ads            = "ads"
	Threat         = "threat"
	NewDestination = "new_destination"
	NXBurst        = "nx_burst"
	LookupData     = "lookup_data"
	Beacon         = "beacon"
	Flood          = "flood"
)

// The scenarios' timing is real time, whatever the rate: so are the windows of the detectors they are to meet.
const (
	threatStart = 30 * time.Second
	threatGap   = 2 * time.Minute

	newDestinationStart = time.Minute

	nxStart = 90 * time.Second
	nxGap   = 4500 * time.Millisecond

	lookupStart = 2 * time.Minute
	lookupGap   = 3600 * time.Millisecond

	beaconStart  = 10 * time.Second
	beaconGap    = 5 * time.Minute
	beaconJitter = 2 * time.Second

	// The flood is over and worked off before the next scenario begins: what is asked meanwhile may get lost with it.
	floodStart     = 40 * time.Second
	floodQuestions = 400_000
	floodNames     = 1000 // few: homeguard answers from its cache, faster than it writes its query log
	floodWorkers   = 64   // of an Asker that waits for the answers

	failuresPerLog = 100
)

// DefaultScenarios returns every scenario but Flood.
func DefaultScenarios() []string {
	return []string{Ads, Threat, NewDestination, NXBurst, LookupData, Beacon}
}

func allScenarios() []string { return append(DefaultScenarios(), Flood) }

// ParseScenarios splits a comma-separated list of scenario names. "" gives DefaultScenarios, "none" no scenario and
// "all" every one, Flood included.
func ParseScenarios(s string) ([]string, error) {
	switch strings.TrimSpace(s) {
	case "":
		return DefaultScenarios(), nil
	case "none":
		return []string{}, nil
	case "all":
		return allScenarios(), nil
	}
	var names []string
	for name := range strings.SplitSeq(s, ",") {
		name = strings.TrimSpace(name)
		if err := checkScenario(name); err != nil {
			return nil, err
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, nil
}

func checkScenario(name string) error {
	if all := allScenarios(); !slices.Contains(all, name) {
		return fmt.Errorf("unknown scenario %q, want none, all or some of %s", name, strings.Join(all, ","))
	}
	return nil
}

// Options says what Run sends.
type Options struct {
	World     *world.World
	Asker     Asker
	Scenarios []string // names of scenarios; empty: the baseline only
	Rate      float64  // speed of the baseline, 1 = default; <= 0 means 1
	Seed      int64    // for jitter and choices
	// Logf gets the scenario stages and the counted errors, from several goroutines at once; nil: silent.
	Logf func(format string, args ...any)
}

// runner is one Run.
type runner struct {
	world    *world.World
	asker    Asker
	on       map[string]bool // the chosen scenarios
	rate     float64
	seed     int64
	logf     func(format string, args ...any)
	failures atomic.Int64
}

// Run sends the baseline of every device and the chosen scenarios until ctx ends, then returns nil. Options it cannot
// work with are an error at once.
func Run(ctx context.Context, o Options) error {
	if o.World == nil {
		return errors.New("traffic: no world")
	}
	if o.Asker == nil {
		return errors.New("traffic: no asker")
	}
	r := &runner{
		world: o.World, asker: o.Asker, on: map[string]bool{}, rate: o.Rate, seed: o.Seed, logf: o.Logf,
	}
	if r.rate <= 0 {
		r.rate = 1
	}
	for _, name := range o.Scenarios {
		if err := checkScenario(name); err != nil {
			return fmt.Errorf("traffic: %w", err)
		}
		r.on[name] = true
	}

	var wg sync.WaitGroup
	for i, d := range r.world.All() {
		rng := newRand(r.seed, baselineStream+uint64(i)) //nolint:gosec // an index is never negative
		wg.Go(func() { r.baseline(ctx, d, rng) })
	}
	for name, script := range map[string]func(context.Context){
		Ads: r.ads, Threat: r.threat, NewDestination: r.newDestination, NXBurst: r.nxBurst,
		LookupData: r.lookupData, Beacon: r.beacon, Flood: r.flood,
	} {
		if r.on[name] {
			wg.Go(func() { script(ctx) })
		}
	}
	wg.Wait()
	return nil
}

// ads only tells: the questions are part of the baseline.
func (r *runner) ads(ctx context.Context) {
	r.log(ctx, "%s: every device that is not quiet asks names of the ads list in %.0f %% of its questions: "+
		"expect them blocked, no incident", Ads, adShare*100)
}

func (r *runner) threat(ctx context.Context) {
	r.repeat(ctx, stage{
		scenario: Threat, from: r.world.Phone(), start: threatStart,
		expect: "threat_blocked and an open incident",
	}, r.world.Scenarios.Threat, func() time.Duration { return threatGap })
}

func (r *runner) newDestination(ctx context.Context) {
	name := r.world.Scenarios.NewDestination
	s := stage{
		scenario: NewDestination, from: r.world.Sensor(), start: newDestinationStart,
		what:   name + " once",
		expect: "a new_destination signal, no incident",
	}
	// Never again: calls in a rhythm would be a beacon after two hours, and two kinds of signals an incident.
	if pause(ctx, s.start) {
		r.started(ctx, s)
		r.ask(ctx, s.from, name, dns.TypeA, false)
	}
}

func (r *runner) beacon(ctx context.Context) {
	rng := newRand(r.seed, beaconStream)
	r.repeat(ctx, stage{
		scenario: Beacon, from: r.world.TV(), start: beaconStart,
		expect: "a beacon signal after a good 2 hours",
	}, r.world.Scenarios.Beacon, func() time.Duration {
		return beaconGap - beaconJitter + time.Duration(rng.Int64N(int64(2*beaconJitter)+1))
	})
}

func (r *runner) nxBurst(ctx context.Context) {
	names := r.world.Scenarios.NXDomains
	r.once(ctx, stage{
		scenario: NXBurst, from: r.world.Laptop(), start: nxStart,
		what:   fmt.Sprintf("%d names that do not exist, one every %s", len(names), nxGap),
		expect: "an nx_burst signal",
	}, names, nxGap)
}

func (r *runner) lookupData(ctx context.Context) {
	names := r.world.Scenarios.LookupNames
	r.once(ctx, stage{
		scenario: LookupData, from: r.world.Laptop(), start: lookupStart,
		what: fmt.Sprintf("%d names with data in them below %s, one every %s",
			len(names), r.world.Scenarios.LookupDomain, lookupGap),
		expect: "a lookup_data signal and, with nx_burst, a behaviour incident",
	}, names, lookupGap)
}

func (r *runner) flood(ctx context.Context) {
	domain := r.world.Scenarios.FloodDomain
	s := stage{
		scenario: Flood, from: r.world.Laptop(), start: floodStart,
		what: fmt.Sprintf("%d questions for %d names below %s, as fast as it can",
			floodQuestions, floodNames, domain),
		expect: "dropped > 0 in the overview",
	}
	name := func(i int) string { return strconv.Itoa(i%floodNames+1) + "." + domain }
	if !pause(ctx, s.start) {
		return
	}
	r.started(ctx, s)
	if f, ok := r.asker.(Flooder); ok {
		if sent, err := f.Flood(ctx, s.from, floodQuestions, name); err != nil {
			r.log(ctx, "%s: only %d of %d questions sent: %v", Flood, sent, floodQuestions, err)
			return
		}
	} else {
		r.askAll(ctx, s.from, floodQuestions, name)
	}
	r.done(ctx, s)
}

// askAll is the flood of an Asker that is no Flooder: as many questions at once as there are workers.
func (r *runner) askAll(ctx context.Context, from *world.Device, n int, name func(i int) string) {
	var (
		wg   sync.WaitGroup
		next atomic.Int64
	)
	for range floodWorkers {
		wg.Go(func() {
			for ctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				r.ask(ctx, from, name(i), dns.TypeA, false)
			}
		})
	}
	wg.Wait()
}

// stage is what the log says of a scenario, and when it begins.
type stage struct {
	scenario string
	from     *world.Device
	start    time.Duration // after the start of Run
	what     string        // what is asked
	expect   string        // the effect in the product
}

// repeat asks for one name from s.start on, for as long as ctx lasts, and logs the first time.
func (r *runner) repeat(ctx context.Context, s stage, name string, gap func() time.Duration) {
	s.what = name
	// The next time counts from the planned one: a slow answer does not shift the rhythm.
	next := time.Now().Add(s.start)
	for first := true; pause(ctx, time.Until(next)); first = false {
		if first {
			r.started(ctx, s)
		}
		r.ask(ctx, s.from, name, dns.TypeA, false)
		next = next.Add(gap())
	}
}

// once asks for every name one time, from s.start on.
func (r *runner) once(ctx context.Context, s stage, names []string, gap time.Duration) {
	next := time.Now().Add(s.start)
	for i, name := range names {
		if !pause(ctx, time.Until(next)) {
			return
		}
		if i == 0 {
			r.started(ctx, s)
		}
		r.ask(ctx, s.from, name, dns.TypeA, false)
		next = next.Add(gap)
	}
	r.done(ctx, s)
}

func (r *runner) started(ctx context.Context, s stage) {
	r.log(ctx, "%s: %s (%s) asks %s: expect %s", s.scenario, s.from.Name, s.from.Addr, s.what, s.expect)
}

func (r *runner) done(ctx context.Context, s stage) {
	r.log(ctx, "%s: %s (%s) is done asking %s: expect %s", s.scenario, s.from.Name, s.from.Addr, s.what, s.expect)
}

// ask sends one question; a failed one is counted, the first and then every failuresPerLog-th logged.
func (r *runner) ask(ctx context.Context, from *world.Device, name string, qtype uint16, tcp bool) {
	_, err := r.asker.Ask(ctx, from, name, qtype, tcp)
	if err == nil || ctx.Err() != nil {
		return
	}
	if n := r.failures.Add(1); n == 1 || n%failuresPerLog == 0 {
		r.log(ctx, "failed questions: %d, the latest %s from %s (%s): %v", n, name, from.Name, from.Addr, err)
	}
}

// log is silent once ctx ended.
func (r *runner) log(ctx context.Context, format string, args ...any) {
	if r.logf != nil && ctx.Err() == nil {
		r.logf(format, args...)
	}
}

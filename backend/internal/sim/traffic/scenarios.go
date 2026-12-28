package traffic

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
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
	Rotate         = "rotate"
	Guest          = "guest"
	SafeSearch     = "safe_search"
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

	defaultRotate = 10 * time.Minute // a real device takes a day
	rotateAgain   = 3 * time.Second  // after the router learned the new address; the guest's too

	guestStart = 3 * time.Minute

	safeSearchStart  = 15 * time.Second
	minSafeSearchGap = 10 * time.Second
	maxSafeSearchGap = 2 * time.Minute

	// The flood is over and worked off before the next scenario begins: what is asked meanwhile may get lost with it.
	floodStart     = 40 * time.Second
	floodQuestions = 400_000
	floodNames     = 1000 // few: homeguard answers from its cache, faster than it writes its query log
	floodWorkers   = 64   // of an Asker that waits for the answers

	failuresPerLog = 100
)

// DefaultScenarios returns every scenario but Flood.
func DefaultScenarios() []string {
	return []string{Ads, Threat, NewDestination, NXBurst, LookupData, Beacon, Rotate, Guest, SafeSearch}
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

// Options says what Run sends, and how it changes the network it sends in.
type Options struct {
	World     *world.World
	Asker     Asker
	Scenarios []string // names of scenarios; empty: the everyday mix only
	Rate      float64  // speed of the everyday mix, 1 = default; <= 0 means 1
	Seed      int64    // for jitter and choices

	// Join makes an address usable as a source; nil: nothing to do.
	Join func(addr netip.Addr) error
	// Heard puts an address into the router's neighbour table; nil: nothing to do.
	Heard func(addr netip.Addr, mac string) error
	// TempStart is the index of the temporary address (world.Device.Temp) the phone has at the start, OtherTemp the one
	// the other Apple devices have all along. Both are usable and known to the router already.
	TempStart, OtherTemp int
	// GuestKnown says that homeguard knows the guest from an earlier run.
	GuestKnown bool
	// Rotate is how often the scenario Rotate takes the next temporary address; <= 0 means 10 minutes.
	Rotate time.Duration

	// Logf gets the scenario stages and the counted errors, from several goroutines at once; nil: silent.
	Logf func(format string, args ...any)
}

// runner is one Run.
type runner struct {
	world      *world.World
	asker      Asker
	on         map[string]bool // the chosen scenarios
	rate       float64
	seed       int64
	join       func(addr netip.Addr) error
	heard      func(addr netip.Addr, mac string) error
	tempStart  int
	otherTemp  int
	phoneTemp  atomic.Int64 // index of the phone's current temporary address
	guestKnown bool
	rotation   time.Duration
	logf       func(format string, args ...any)
	failures   atomic.Int64
}

// Run sends the everyday mix of every device and the chosen scenarios until ctx ends, then returns nil. Options it
// cannot work with are an error at once.
func Run(ctx context.Context, o Options) error {
	if o.World == nil {
		return errors.New("traffic: no world")
	}
	if o.Asker == nil {
		return errors.New("traffic: no asker")
	}
	if first := min(o.TempStart, o.OtherTemp); first < 0 {
		return fmt.Errorf("traffic: no temporary address %d", first)
	}
	r := &runner{
		world: o.World, asker: o.Asker, on: map[string]bool{}, rate: o.Rate, seed: o.Seed,
		join: o.Join, heard: o.Heard, tempStart: o.TempStart, otherTemp: o.OtherTemp, guestKnown: o.GuestKnown,
		rotation: o.Rotate, logf: o.Logf,
	}
	r.phoneTemp.Store(int64(o.TempStart))
	if r.rate <= 0 {
		r.rate = 1
	}
	if r.join == nil {
		r.join = func(netip.Addr) error { return nil }
	}
	if r.heard == nil {
		r.heard = func(netip.Addr, string) error { return nil }
	}
	if r.rotation <= 0 {
		r.rotation = defaultRotate
	}
	for _, name := range o.Scenarios {
		if err := checkScenario(name); err != nil {
			return fmt.Errorf("traffic: %w", err)
		}
		r.on[name] = true
	}

	var wg sync.WaitGroup
	for i, d := range r.world.All() {
		wg.Go(func() { r.play(ctx, d, i) })
	}
	for name, script := range map[string]func(context.Context){
		Ads: r.ads, Threat: r.threat, NewDestination: r.newDestination, NXBurst: r.nxBurst,
		LookupData: r.lookupData, Beacon: r.beacon, Rotate: r.rotate, Guest: r.guest,
		SafeSearch: r.safeSearch, Flood: r.flood,
	} {
		if r.on[name] {
			wg.Go(func() { script(ctx) })
		}
	}
	wg.Wait()
	return nil
}

// ads only tells: the questions are part of the mix.
func (r *runner) ads(ctx context.Context) {
	r.log(ctx, "%s: every device that is not quiet asks names of the ads list in about 8 %% of its questions: "+
		"expect them blocked, no incident", Ads)
}

func (r *runner) threat(ctx context.Context) {
	r.repeat(ctx, stage{
		scenario: Threat, from: stable(r.world.Phone()), start: threatStart,
		expect: "threat_blocked and an open incident",
	}, r.world.Scenarios.Threat, func() time.Duration { return threatGap })
}

func (r *runner) newDestination(ctx context.Context) {
	name := r.world.Scenarios.NewDestination
	s := stage{
		scenario: NewDestination, from: stable(r.world.Sensor()), start: newDestinationStart,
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
		scenario: Beacon, from: stable(r.world.TV()), start: beaconStart,
		expect: "a beacon signal after a good 2 hours",
	}, r.world.Scenarios.Beacon, func() time.Duration {
		return beaconGap - beaconJitter + time.Duration(rng.Int64N(int64(2*beaconJitter)+1))
	})
}

func (r *runner) nxBurst(ctx context.Context) {
	names := r.world.Scenarios.NXDomains
	r.once(ctx, stage{
		scenario: NXBurst, from: stable(r.world.Laptop()), start: nxStart,
		what:   fmt.Sprintf("%d names that do not exist, one every %s", len(names), nxGap),
		expect: "an nx_burst signal",
	}, names, nxGap)
}

func (r *runner) lookupData(ctx context.Context) {
	names := r.world.Scenarios.LookupNames
	r.once(ctx, stage{
		scenario: LookupData, from: stable(r.world.Laptop()), start: lookupStart,
		what: fmt.Sprintf("%d names with data in them below %s, one every %s",
			len(names), r.world.Scenarios.LookupDomain, lookupGap),
		expect: "a lookup_data signal and, with nx_burst, a behaviour incident",
	}, names, lookupGap)
}

// rotate gives the phone its next temporary address again and again.
func (r *runner) rotate(ctx context.Context) {
	phone := r.world.Phone()
	rng := newRand(r.seed, rotateStream)
	next := time.Now()
	for index := r.tempStart + 1; ; index++ {
		next = next.Add(r.rotation)
		if !pause(ctx, time.Until(next)) {
			return
		}
		from := source{phone.Name, phone.Temp(index)}
		if err := r.join(from.addr); err != nil {
			r.stopped(ctx, Rotate, from, err)
			return
		}
		r.started(ctx, stage{
			scenario: Rotate, from: from,
			what: "from its new temporary address", expect: "the same device after the merge",
		})
		// Any of its names, never a fixed one: that would be a beacon.
		ask := func() { r.ask(ctx, from, phone.Names[rng.IntN(len(phone.Names))], dns.TypeA, false) }
		ask()
		// Only now, on purpose: the phone knows the router's MAC and asks without a new neighbour search, the router
		// learns the address when it answers. So homeguard sees the first question without a MAC and has to merge.
		if err := r.heard(from.addr, phone.MAC); err != nil {
			r.stopped(ctx, Rotate, from, err)
			return
		}
		if !pause(ctx, rotateAgain) {
			return
		}
		ask()
		r.phoneTemp.Store(int64(index))
	}
}

// guest lets a device join that homeguard has never seen, or not since an earlier run.
func (r *runner) guest(ctx context.Context) {
	guest := r.world.Guest
	s := stage{
		scenario: Guest, from: stable(guest), start: guestStart,
		what: "for the first time", expect: "a new device in the default profile, learning",
	}
	if r.guestKnown {
		s.what, s.expect = "for the first time in this run", "the guest from the last run again, no new device"
	}
	if !pause(ctx, s.start) {
		return
	}
	for _, addr := range guest.Addrs() {
		if err := r.join(addr); err != nil {
			r.stopped(ctx, Guest, source{guest.Name, addr}, err)
			return
		}
	}
	// Before its first question: a new device has to search the router, which learns the address from that.
	for _, addr := range guest.Addrs() {
		if err := r.heard(addr, guest.MAC); err != nil {
			r.stopped(ctx, Guest, source{guest.Name, addr}, err)
			return
		}
	}
	r.started(ctx, s)
	// At once, as the log says: the mix begins with a pause of up to minutes.
	ask := func() { r.ask(ctx, s.from, guest.Names[0], dns.TypeA, false) }
	ask()
	// Homeguard may have read the neighbour table just before the guest was in it, and reads it again only after a
	// moment. Until the address asks once more, the guest would be two devices: this one and that of its IPv6 address.
	if !pause(ctx, rotateAgain) {
		return
	}
	ask()
	r.play(ctx, guest, len(r.world.Devices))
}

// safeSearch asks for the search names again and again, each round in another order: in a fixed one a name would come
// in a rhythm.
func (r *runner) safeSearch(ctx context.Context) {
	names := r.world.Search()
	withHTTPS := names[0]
	rng := newRand(r.seed, safeSearchStream)
	s := stage{
		scenario: SafeSearch, from: stable(r.world.Kid()), start: safeSearchStart,
		what:   "search engines and YouTube now and then",
		expect: "safe search answers and blocked engines in the query log",
	}
	if !pause(ctx, s.start) {
		return
	}
	r.started(ctx, s)
	for {
		rng.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
		for _, name := range names {
			r.ask(ctx, s.from, name, dns.TypeA, false)
			r.ask(ctx, s.from, name, dns.TypeAAAA, false)
			if name == withHTTPS {
				r.ask(ctx, s.from, name, dns.TypeHTTPS, false)
			}
			gap := minSafeSearchGap + time.Duration(rng.Int64N(int64(maxSafeSearchGap-minSafeSearchGap)+1))
			if !pause(ctx, gap) {
				return
			}
		}
	}
}

func (r *runner) flood(ctx context.Context) {
	domain := r.world.Scenarios.FloodDomain
	s := stage{
		scenario: Flood, from: stable(r.world.Laptop()), start: floodStart,
		what: fmt.Sprintf("%d questions for %d names below %s, as fast as it can",
			floodQuestions, floodNames, domain),
		expect: "the overview to name the queries the rate limit dropped, most of them",
	}
	name := func(i int) string { return strconv.Itoa(i%floodNames+1) + "." + domain }
	if !pause(ctx, s.start) {
		return
	}
	r.started(ctx, s)
	if f, ok := r.asker.(Flooder); ok {
		if sent, err := f.Flood(ctx, s.from.addr, floodQuestions, name); err != nil {
			r.log(ctx, "%s: only %d of %d questions sent: %v", Flood, sent, floodQuestions, err)
			return
		}
	} else {
		r.askAll(ctx, s.from, floodQuestions, name)
	}
	r.done(ctx, s)
}

// askAll is the flood of an Asker that is no Flooder: as many questions at once as there are workers.
func (r *runner) askAll(ctx context.Context, from source, n int, name func(i int) string) {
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

// source is who asks, and from which of its addresses.
type source struct {
	device string // its name
	addr   netip.Addr
}

// stable is the device with the address that never changes.
func stable(d *world.Device) source { return source{d.Name, d.V4} }

func (s source) String() string { return fmt.Sprintf("%s (%s)", s.device, s.addr) }

// stage is what the log says of a scenario, and when it begins.
type stage struct {
	scenario string
	from     source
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
	r.log(ctx, "%s: %s asks %s: expect %s", s.scenario, s.from, s.what, s.expect)
}

func (r *runner) done(ctx context.Context, s stage) {
	r.log(ctx, "%s: %s is done asking %s: expect %s", s.scenario, s.from, s.what, s.expect)
}

// stopped tells that the network did not take an address.
func (r *runner) stopped(ctx context.Context, scenario string, from source, err error) {
	r.log(ctx, "%s: stopped, no address for %s: %v", scenario, from, err)
}

// ask sends one question; a failed one is counted, the first and then every failuresPerLog-th logged.
func (r *runner) ask(ctx context.Context, from source, name string, qtype uint16, tcp bool) {
	_, err := r.asker.Ask(ctx, from.addr, name, qtype, tcp)
	if err == nil || ctx.Err() != nil {
		return
	}
	if n := r.failures.Add(1); n == 1 || n%failuresPerLog == 0 {
		r.log(ctx, "failed questions: %d, the latest %s from %s: %v", n, name, from, err)
	}
}

// log is silent once ctx ended.
func (r *runner) log(ctx context.Context, format string, args ...any) {
	if r.logf != nil && ctx.Err() == nil {
		r.logf(format, args...)
	}
}

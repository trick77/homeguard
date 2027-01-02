package traffic

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/behaviour"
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
	Lookback       = "lookback"
	Freeze         = "freeze"
	Ban            = "ban"
	Bypass         = "bypass"
	Listed         = "listed"
	Service        = "service"
	VPN            = "vpn"
	Rebind         = "rebind"
	Border         = "border"
	Twins          = "twins"
	Unnamed        = "unnamed"
	DomainBurst    = "domain_burst"
	Flood          = "flood"
)

// The scenarios' timing is real time, whatever the rate: so are the windows of the detectors they are to meet.
const (
	threatStart = 30 * time.Second
	threatGap   = 2 * time.Minute

	newDestinationStart = time.Minute

	nxStart = 90 * time.Second
	nxGap   = 4500 * time.Millisecond

	burstStart = 50 * time.Second
	burstGap   = 100 * time.Millisecond // below the rate limit, with the phone's everyday questions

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
	maxSafeSearchGap = 2 * time.Minute // both for Listed too

	bypassStart  = 25 * time.Second
	vpnStart     = 28 * time.Second
	listedStart  = 32 * time.Second
	serviceStart = 35 * time.Second
	rebindStart  = 37 * time.Second

	borderStart = 45 * time.Second
	borderAgain = 3 * time.Minute // homeguard looks around a minute after the first question at the latest

	// Long after the first question of the beacon: its domain has to be in what the TV is frozen to, or it is refused.
	freezeStart   = 70 * time.Second
	freezeAfter   = 3 * time.Second // for homeguard to note who asked; before the ban too
	lookbackStart = 80 * time.Second
	banStart      = 100 * time.Second

	// The flood is over and worked off before the next scenario begins: what is asked meanwhile may get lost with it.
	floodStart     = 40 * time.Second
	floodQuestions = 400_000
	floodNames     = 1000 // few: homeguard answers from its cache, faster than it writes its query log
	floodWorkers   = 64   // of an Asker that waits for the answers

	failuresPerLog = 100
)

// DefaultScenarios returns every scenario but Flood.
func DefaultScenarios() []string {
	return []string{
		Ads, Threat, NewDestination, NXBurst, LookupData, Beacon, Rotate, Guest, SafeSearch, Lookback, Freeze, Ban,
		Bypass, Listed, Service, VPN, Rebind, Border, Twins, Unnamed, DomainBurst,
	}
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
	// Freeze has homeguard freeze a device; nil: nothing to do.
	Freeze func(d *world.Device) error
	// Ban has homeguard ban a device; nil: nothing to do.
	Ban func(d *world.Device) error
	// ListThreat puts a domain on the threat list and has homeguard load that anew; nil: nothing to do.
	ListThreat func(domain string) error
	// Border gives a device its address world.Device.Border and, with tell, has it tell that by multicast DNS; nil:
	// nothing to do.
	Border func(d *world.Device, tell bool) error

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
	freezeIt   func(d *world.Device) error
	banIt      func(d *world.Device) error
	listThreat func(domain string) error
	borderIt   func(d *world.Device, tell bool) error
	earlier    string // the domain of World.Earlier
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
		rotation: o.Rotate, freezeIt: o.Freeze, banIt: o.Ban, listThreat: o.ListThreat, borderIt: o.Border,
		logf: o.Logf,
	}
	_, r.earlier = r.world.Earlier()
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
	if r.freezeIt == nil {
		r.freezeIt = func(*world.Device) error { return nil }
	}
	if r.banIt == nil {
		r.banIt = func(*world.Device) error { return nil }
	}
	if r.listThreat == nil {
		r.listThreat = func(string) error { return nil }
	}
	if r.borderIt == nil {
		r.borderIt = func(*world.Device, bool) error { return nil }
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
		SafeSearch: r.safeSearch, Lookback: r.lookback, Freeze: r.freeze, Ban: r.ban, Bypass: r.bypass,
		Listed: r.listed, Service: r.service, VPN: r.vpn, Rebind: r.rebind, Border: r.border, Twins: r.twins,
		Unnamed: r.unnamed, DomainBurst: r.domainBurst, Flood: r.flood,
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
	// Never again: calls in a rhythm would be a beacon after two hours, and two kinds of signals an incident.
	r.single(ctx, stage{
		scenario: NewDestination, from: stable(r.world.Sensor()), start: newDestinationStart,
		expect: "a new_destination signal, no incident",
	}, r.world.Scenarios.NewDestination)
}

func (r *runner) beacon(ctx context.Context) {
	rng := newRand(r.seed, beaconStream)
	r.repeat(ctx, stage{
		scenario: Beacon, from: stable(r.world.TV()), start: beaconStart,
		expect: "a beacon signal after a good 2 hours and, with freeze, a behaviour incident",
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

func (r *runner) domainBurst(ctx context.Context) {
	names := r.world.Scenarios.Burst
	r.once(ctx, stage{
		scenario: DomainBurst, from: stable(r.world.Phone()), start: burstStart,
		what:   fmt.Sprintf("%d names, each of another domain, one every %s", len(names), burstGap),
		expect: "a domain_burst signal that says what is usual for it, no incident for it",
	}, names, burstGap)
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
			if !pause(ctx, searchGap(rng)) {
				return
			}
		}
	}
}

// searchGap is the pause to the next name of safeSearch and listed.
func searchGap(rng *rand.Rand) time.Duration {
	return minSafeSearchGap + time.Duration(rng.Int64N(int64(maxSafeSearchGap-minSafeSearchGap)+1))
}

// listed asks for what only a list knows as encrypted DNS or a search engine, from two profiles, one that refuses it
// and one that does not. Again and again, in no rhythm, like safeSearch.
func (r *runner) listed(ctx context.Context) {
	names := []string{world.ListedResolver, world.ListedEngine}
	rng := newRand(r.seed, listedStream)
	kid := stage{
		scenario: Listed, from: stable(r.world.Kid()), start: listedStart, what: strings.Join(names, " and "),
		expect: "NXDOMAIN for the first, the second blocked, each with its list in the query log, no signal",
	}
	phone := stage{scenario: Listed, from: stable(r.world.Phone()), what: kid.what, expect: "answers and no signal"}
	if !pause(ctx, kid.start) {
		return
	}
	r.started(ctx, kid)
	r.started(ctx, phone)
	for {
		rng.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
		for _, name := range names {
			r.ask(ctx, kid.from, name, dns.TypeA, false)
			r.ask(ctx, phone.from, name, dns.TypeA, false)
			if !pause(ctx, searchGap(rng)) {
				return
			}
		}
	}
}

// lookback asks nothing: the device did, in the seeded history.
func (r *runner) lookback(ctx context.Context) {
	d, domain := r.world.Earlier()
	if !pause(ctx, lookbackStart) {
		return
	}
	r.log(ctx, "%s: %s asked for %s in the days before, the threat list has it from now on: "+
		"expect an incident \"before listed\" with that date and one notification, once per database",
		Lookback, stable(d), domain)
	if err := r.listThreat(domain); err != nil {
		r.log(ctx, "%s: stopped, the threat list is as it was: %v", Lookback, err)
	}
}

// freeze has the TV frozen, then asks for a domain it never asked for.
func (r *runner) freeze(ctx context.Context) {
	tv := r.world.TV()
	if (r.on[SafeSearch] || r.on[Listed]) && r.world.Kid() == tv {
		r.log(ctx, "%s: left out, in a world this small %s has the kid's names to ask for", Freeze, tv.Name)
		return
	}
	if !pause(ctx, freezeStart) {
		return
	}
	// The history has no MAC for homeguard to check, only a question brings it. The TV may not have asked one yet.
	r.ask(ctx, stable(tv), tv.Names[0], dns.TypeA, false)
	if !pause(ctx, freezeAfter) {
		return
	}
	if err := r.freezeIt(tv); err != nil {
		r.log(ctx, "%s: stopped, %s is not frozen: %v", Freeze, tv.Name, err)
		return
	}
	r.single(ctx, stage{
		scenario: Freeze, from: stable(tv),
		expect: "it refused, for the TV is frozen by now, \"outside frozen profile\" in the query log, and a frozen signal",
	}, r.world.Scenarios.Frozen)
}

// ban has a device banned that goes on with its everyday questions, then has it ask for a threat.
func (r *runner) ban(ctx context.Context) {
	d := r.world.Outcast()
	if d == nil {
		r.log(ctx, "%s: left out, in a world this small every device is in another scenario", Ban)
		return
	}
	if !pause(ctx, banStart) {
		return
	}
	// As in freeze: only a question brings the MAC.
	r.ask(ctx, stable(d), d.Names[0], dns.TypeA, false)
	if !pause(ctx, freezeAfter) {
		return
	}
	if err := r.banIt(d); err != nil {
		r.log(ctx, "%s: stopped, %s is not banned: %v", Ban, d.Name, err)
		return
	}
	r.single(ctx, stage{
		scenario: Ban, from: stable(d),
		expect: "an incident and a notification, and \"device banned\" in the query log for all else it asks from now on",
	}, r.world.Scenarios.Threat)
}

// bypass asks for encrypted DNS elsewhere from two profiles, one that lets it through and one that does not.
func (r *runner) bypass(ctx context.Context) {
	r.single(ctx, stage{
		scenario: Bypass, from: stable(r.world.Phone()), start: bypassStart,
		expect: "an answer and no signal: Apple devices look it up with the relay switched off too",
	}, world.PrivateRelay)
	r.single(ctx, stage{
		scenario: Bypass, from: stable(r.world.Kid()),
		expect: "NXDOMAIN, its profile keeps DNS here, and a bypass signal that says refused",
	}, world.OtherResolver)
}

// service asks for a service the kid's profile blocks.
func (r *runner) service(ctx context.Context) {
	r.single(ctx, stage{
		scenario: Service, from: stable(r.world.Kid()), start: serviceStart,
		expect: "it refused, the service blocked in the query log, no signal",
	}, world.BlockedService)
}

// vpn asks for what the app of a VPN service talks to.
func (r *runner) vpn(ctx context.Context) {
	r.single(ctx, stage{
		scenario: VPN, from: stable(r.world.Laptop()), start: vpnStart,
		expect: "an answer and a vpn signal, in no incident",
	}, world.VPN)
}

// rebind asks for a public name that leads to the router.
func (r *runner) rebind(ctx context.Context) {
	r.single(ctx, stage{
		scenario: Rebind, from: stable(r.world.Laptop()), start: rebindStart,
		expect: "it refused, \"points into the home\" in the query log, no signal",
	}, world.Rebind)
}

// border has two devices ask from an address whose MAC the router never learns, but which they tell themselves.
func (r *runner) border(ctx context.Context) {
	if !pause(ctx, borderStart) {
		return
	}
	steps := []struct {
		d      *world.Device
		expect string
	}{
		{r.world.Laptop(), "a device without a name for a moment, then none: it is this one"},
		{r.world.Kid(), "a device without a name that looks like this one: it has a profile of its own"},
	}
	for _, s := range steps {
		from := source{s.d.Name, s.d.Border()}
		if err := r.borderIt(s.d, true); err != nil {
			r.stopped(ctx, Border, from, err)
			return
		}
		r.started(ctx, stage{
			scenario: Border, from: from, what: "from an address of another router's network", expect: s.expect,
		})
		r.ask(ctx, from, s.d.Names[0], dns.TypeA, false)
	}
	r.reticent(ctx)
	if !pause(ctx, borderAgain) {
		return
	}
	for _, s := range steps {
		r.ask(ctx, source{s.d.Name, s.d.Border()}, s.d.Names[1], dns.TypeA, false)
	}
}

// reticent has a device ask from two addresses at once that never tells they are both its own.
func (r *runner) reticent(ctx context.Context) {
	d := r.world.Reticent()
	if d == nil {
		return
	}
	from := source{d.Name, d.Border()}
	if err := r.borderIt(d, false); err != nil {
		r.stopped(ctx, Border, from, err)
		return
	}
	r.started(ctx, stage{
		scenario: Border, from: from, what: "all it knows, from an address of another router's network and its own at once",
		expect: "a device without a name that looks like this one after 10 minutes, by what it looks up",
	})
	_, earlier := r.world.Earlier()
	for _, name := range d.Names {
		if behaviour.Under(name, []string{earlier}) {
			continue // only ever asked for before it got on the threat list
		}
		r.ask(ctx, stable(d), name, dns.TypeA, false)
		r.ask(ctx, from, name, dns.TypeA, false)
	}
}

// twins has each of the devices that share a name ask now and then, all along: one that went quiet when the other came
// would be the same one under a new MAC.
func (r *runner) twins(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	told := map[string]bool{}
	for i, d := range r.world.Twins {
		if !told[d.Name] {
			told[d.Name] = true
			expect := "devices of their own, told apart by the end of their MAC"
			if d.Kind == world.Watch { // of three nobody can say which two would be one
				expect += ", after 10 minutes one that looks like the other"
			}
			r.started(ctx, stage{
				scenario: Twins, from: stable(d), what: "now and then, as others of that name do", expect: expect,
			})
		}
		wg.Go(func() { r.nowAndThen(ctx, d, twinStream+uint64(i)) }) //nolint:gosec // an index
	}
}

// nowAndThen has d ask for its names until ctx ends.
func (r *runner) nowAndThen(ctx context.Context, d *world.Device, stream uint64) {
	rng := newRand(r.seed, stream)
	for {
		r.ask(ctx, stable(d), d.Names[rng.IntN(len(d.Names))], dns.TypeA, false)
		if !pause(ctx, searchGap(rng)) {
			return
		}
	}
}

func (r *runner) unnamed(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	expect := []string{"headed with what it probably is, within minutes", "shown by its address, nothing tells what it is"}
	for i, d := range world.Unnamed {
		r.started(ctx, stage{scenario: Unnamed, from: stable(d), what: "now and then", expect: expect[i]})
		wg.Go(func() { r.nowAndThen(ctx, d, unnamedStream+uint64(i)) }) //nolint:gosec // an index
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

// single asks for one name a single time, s.start from now.
func (r *runner) single(ctx context.Context, s stage, name string) {
	s.what = name + " once"
	if pause(ctx, s.start) {
		r.started(ctx, s)
		r.ask(ctx, s.from, name, dns.TypeA, false)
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

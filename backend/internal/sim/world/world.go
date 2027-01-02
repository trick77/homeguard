// Package world invents the home network and the internet the traffic simulator works with: the devices, the names
// they ask for, what is on the block lists and the names of the staged scenarios. It is a pure function of a seed and
// a device count, so every part of the simulator, and every run, sees the same world. It does no I/O.
package world

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/safesearch"
)

// LocalDomain is the domain of the home network's own names.
const LocalDomain = "lan"

// The home network.
var (
	Prefix4 = netip.MustParsePrefix("192.168.1.0/24")
	Prefix6 = netip.MustParsePrefix("fd7a:6c61:6e00:1::/64")
	// Router4 and Router6 are the router's, where homeguard answers.
	Router4 = netip.MustParseAddr("192.168.1.1")
	Router6 = netip.MustParseAddr("fd7a:6c61:6e00:1::1")
	// PrefixBorder is what a Thread border router, a HomePod say, announces in the home network next to Prefix6. The
	// router has no address in it and never learns whose one is.
	PrefixBorder = netip.MustParsePrefix("fd42:6f72:6465:1::/64")
	PrefixLink   = netip.MustParsePrefix("fe80::/64")
)

// Silent is a printer that is online and never asks, in every world the same and in no World.Devices. Its address is
// below those of the others.
var Silent = Device{
	Name: "drucker-estrich", Kind: Printer, Quiet: true, MAC: "00:80:77:5e:00:01", V4: netip.MustParseAddr("192.168.1.10"),
}

// Unnamed are devices the router has no name for, in every world the same and in no World.Devices: one that looks up
// what tells its platform, a real name, and one of which nothing can be told. Name is for the log alone.
var Unnamed = []*Device{
	{
		Name: "a device without a name", Kind: Console, MAC: "e8:da:20:5e:00:01", V4: netip.MustParseAddr("192.168.1.11"),
		Names: []string{"conntest.nintendowifi.net"},
	},
	{
		Name: "another one", Kind: Sensor, Quiet: true, MAC: "90:9a:4a:5e:00:01", V4: netip.MustParseAddr("192.168.1.12"),
		Names: []string{"api.unnamed-device.example"},
	},
}

const (
	minDevices = 4 // the scenarios need a laptop, a phone, a TV and a sensor
	maxDevices = 200

	// stream is the second half of the generator's seed; another value gives another world for every seed.
	stream = 0x686f6d656e6574

	popularDomains = 40
	minDomains     = 40 // of a device that is not quiet
	maxDomains     = 60
	adNames        = 20
	threatNames    = 10
	nxDomains      = 40
	lookupNames    = 50
	burstNames     = 200 // fewer than a burst is for a device of which nothing is known
	lookupLabelLen = 32

	// The last byte of the devices' IPv4 addresses.
	firstHost = 20
	lastHost  = 250

	// A quiet device checks in every so many minutes.
	minCheckIn = 5
	maxCheckIn = 30

	// workLaptop is the first device: it leaves the house on workdays, see Activity.
	workLaptop = "work-laptop"
	guestName  = "handy-gast"
	meshName   = "mesh-knoten"
	watchName  = "watch"
)

// Kind is the sort of device a simulated client is.
type Kind string

// The kinds of simulated devices.
const (
	Laptop   Kind = "laptop"
	Phone    Kind = "phone"
	TV       Kind = "tv"
	Sensor   Kind = "sensor"
	Camera   Kind = "camera"
	Printer  Kind = "printer"
	Speaker  Kind = "speaker"
	Tablet   Kind = "tablet"
	Console  Kind = "console"
	Computer Kind = "computer"
	Mesh     Kind = "mesh"  // a Wi-Fi access point, only among World.Twins
	Watch    Kind = "watch" // only among World.Twins
)

// quiet says whether devices of this kind rarely ask for anything new.
func (k Kind) quiet() bool {
	return k == Sensor || k == Camera || k == Printer || k == Mesh || k == Watch
}

// randomMAC says whether devices of this kind make up a MAC address per network instead of showing their vendor's.
func (k Kind) randomMAC() bool {
	return k == Phone || k == Tablet || k == Laptop || k == Watch
}

// Device is one simulated client.
type Device struct {
	Name  string // host name, one label, e.g. "wohnzimmer-tv"; its PTR name is Name + ".lan"
	Kind  Kind
	Quiet bool       // sensor, camera, printer: rarely asks for anything new
	Apple bool       // has temporary IPv6 addresses and asks for HTTPS records too
	MAC   string     // lower case, with colons
	V4    netip.Addr // in Prefix4
	V6    netip.Addr // the stable one, in Prefix6; the zero Addr for a quiet device, which has IPv4 only
	Names []string   // full host names it asks for in everyday life (normalized: lower case, no trailing dot)

	// CheckIn is the one of Names a quiet device asks for in a fixed rhythm, every CheckInEvery. No other of its names
	// is under the same domain, it would blur the rhythm. "" and 0 for a device that is not quiet.
	CheckIn      string
	CheckInEvery time.Duration
}

// Temp returns the n-th temporary IPv6 address (n from 0 on) of an Apple device, in Prefix6; the zero Addr for any
// other device.
func (d *Device) Temp(n int) netip.Addr {
	if !d.Apple || n < 0 {
		return netip.Addr{}
	}
	return d.addr6("temporary " + strconv.Itoa(n))
}

// Border returns the address the device makes up in PrefixBorder.
func (d *Device) Border() netip.Addr { return d.in(PrefixBorder, "border") }

// Link returns the device's link-local address.
func (d *Device) Link() netip.Addr { return d.in(PrefixLink, "link") }

// Addrs returns the addresses that stay: V4, then V6 when the device has one.
func (d *Device) Addrs() []netip.Addr {
	addrs := []netip.Addr{d.V4}
	if d.V6.IsValid() {
		addrs = append(addrs, d.V6)
	}
	return addrs
}

// addr6 returns the address in Prefix6 for a use of the device. 64 bits of a hash over the unique MAC do not collide
// among the few addresses of a world.
func (d *Device) addr6(use string) netip.Addr { return d.in(Prefix6, use) }

func (d *Device) in(prefix netip.Prefix, use string) netip.Addr {
	sum := sha256.Sum256([]byte(d.MAC + " " + use))
	addr := prefix.Addr().As16()
	copy(addr[8:], sum[:8])
	return netip.AddrFrom16(addr)
}

// Domains returns the distinct registrable domains of d.Names, in order of first appearance.
func (d *Device) Domains() []string {
	var domains []string
	seen := map[string]bool{}
	for _, name := range d.Names {
		domain, ok := behaviour.Registrable(name)
		if !ok || seen[domain] {
			continue
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	return domains
}

// Scenarios holds the names of the staged incidents. Their domains are in no device's Names, and apart from Threat on
// no list.
type Scenarios struct {
	Threat         string   // World.ThreatNames[0]; asked by the phone
	NewDestination string   // a host under a domain no device has in Names; asked by the sensor
	NXDomains      []string // host names, each under its own registrable domain, none of which Exists; asked by the laptop
	LookupDomain   string   // a registrable domain in no device's Names
	LookupNames    []string // distinct names "<32 hex characters>." + LookupDomain; asked by the laptop
	Beacon         string   // a host under a domain no device has in Names; asked by the TV
	FloodDomain    string   // a registrable domain in no device's Names; the flood asks "<n>." + FloodDomain
	Frozen         string   // a host under a domain no device has in Names; asked by the TV once it is frozen
	Burst          []string // host names, each under a domain of its own that is in no device's Names; asked by the phone
}

// Real names of encrypted DNS elsewhere, in no device's Names.
const (
	PrivateRelay  = "mask.icloud.com" // asked by the phone
	OtherResolver = "dns.google"      // asked by the kid's device
)

// BlockedService is a real name of the service the kid's profile blocks; asked by the kid's device, in no device's Names.
const BlockedService = "www.twitch.tv"

// VPN is a real name the app of a VPN service talks to; asked by the laptop, in no device's Names.
const VPN = "api.nordvpn.com"

// Rebind is a public name whose only address is the router's; asked by the laptop, in no device's Names.
const Rebind = "rebind.elsewhere.example"

// Invented names the product does not know by itself, each on the list of its class; asked by the kid's device and the
// phone, in no device's Names.
const (
	ListedResolver = "doh.elsewhere-dns.example"
	ListedEngine   = "www.elsewhere-search.example"
)

// World is the simulated home network and the part of the internet it talks to. It is read-only after New and then
// safe for concurrent use.
type World struct {
	Devices     []*Device // the first four are laptop, phone, TV and sensor
	Guest       *Device   // a phone that is not in Devices: it joins the network later
	Twins       []*Device // not in Devices: three access points that report one name, and two watches that do
	Local       []string  // names of the home network: every device's, without the guest's, and what clients look for
	AdNames     []string  // host names on the ads list, under domains of their own
	ThreatNames []string  // host names on the threat list, under domains of their own
	Scenarios   Scenarios

	known map[string]bool // the registrable domains that exist
}

// New invents the world of a seed with that many devices. The same arguments always give the same world.
func New(seed int64, devices int) (*World, error) {
	if devices < minDevices || devices > maxDevices {
		return nil, fmt.Errorf("world: %d devices, want %d to %d", devices, minDevices, maxDevices)
	}
	g := &generator{
		// A seed is a bit pattern, a negative one is as good as any.
		r:       rand.New(rand.NewPCG(uint64(seed), stream)), //nolint:gosec // reproducible on purpose, no secret
		domains: map[string]bool{},
		hosts:   map[string]int{},
		addrs:   map[netip.Addr]bool{},
		macs:    map[string]bool{},
	}
	popular := make([]string, popularDomains)
	for i := range popular {
		popular[i] = g.domain()
	}

	w := &World{known: map[string]bool{}}
	kinds := []Kind{Laptop, Phone, TV, Sensor, Camera, Printer, Speaker, Tablet, Console, Computer}
	for i := range devices {
		kind := kinds[i%len(kinds)]
		// The phone every world has is the Apple device every world has.
		apple := i == 1 || i > 1 && kind.randomMAC() && g.r.IntN(2) == 0
		name := workLaptop
		if i > 0 {
			name = g.deviceName(kind, apple)
		}
		w.Devices = append(w.Devices, g.device(name, kind, apple, popular))
	}
	w.Guest = g.device(guestName, Phone, false, popular)
	for _, d := range w.Devices {
		w.Local = append(w.Local, d.Name+"."+LocalDomain)
	}
	w.Local = append(w.Local, localProxy, localServices)
	for range adNames {
		w.AdNames = append(w.AdNames, g.host(adHosts))
	}
	for range threatNames {
		w.ThreatNames = append(w.ThreatNames, g.host(threatHosts))
	}
	w.Scenarios = g.scenarios(w.ThreatNames[0])
	// Drawn last: a kept database knows the names above.
	for range 3 {
		w.Twins = append(w.Twins, g.device(meshName, Mesh, false, nil))
	}
	for range 2 {
		w.Twins = append(w.Twins, g.device(watchName, Watch, false, nil))
	}
	for _, d := range slices.Concat(w.Twins, Unnamed) {
		w.know(d.Names...)
	}

	for _, d := range w.All() {
		w.know(d.Names...)
	}
	w.know(w.Guest.Names...)
	w.know(w.AdNames...)
	w.know(w.ThreatNames...)
	s := &w.Scenarios
	w.know(s.NewDestination, s.Beacon, s.LookupDomain, s.FloodDomain, s.Frozen)
	w.know(s.Burst...)
	w.know(PrivateRelay, OtherResolver, BlockedService, VPN, Rebind, ListedResolver, ListedEngine)
	w.know(searchProviders()...)
	return w, nil
}

// searchProviders returns every real name Safe Search redirects, the names it redirects to and the domains it blocks.
func searchProviders() []string {
	names := safesearch.Entries().Blocked
	for _, level := range []string{safesearch.YouTubeModerate, safesearch.YouTubeStrict} {
		for name, target := range safesearch.Redirects(safesearch.Choice{Search: true, YouTube: level}) {
			names = append(names, name, target)
		}
	}
	return names
}

// know makes the registrable domains of names exist.
func (w *World) know(names ...string) {
	for _, name := range names {
		if domain, ok := behaviour.Registrable(name); ok {
			w.known[domain] = true
		}
	}
}

// Laptop returns the device that asks for the scenarios' NXDomains and LookupNames.
func (w *World) Laptop() *Device { return w.Devices[0] }

// Phone returns the device that asks for the scenarios' Threat, and for PrivateRelay.
func (w *World) Phone() *Device { return w.Devices[1] }

// TV returns the device that asks for the scenarios' Beacon and Frozen.
func (w *World) TV() *Device { return w.Devices[2] }

// Sensor returns the device that asks for the scenarios' NewDestination.
func (w *World) Sensor() *Device { return w.Devices[3] }

// Outcast returns the device to ban, nil in a world so small that every one is in another scenario.
func (w *World) Outcast() *Device {
	earlier, _ := w.Earlier()
	for _, d := range slices.Backward(w.Devices[minDevices:]) {
		if d != w.Kid() && d != earlier {
			return d
		}
	}
	return nil
}

// Kid returns the device of the profile with Safe Search, which asks for Search: the first tablet. A world too small
// for one gives another device that is not quiet and in no other scenario, and without that the TV, whose beacon the
// search names do not touch.
func (w *World) Kid() *Device {
	rest := w.Devices[minDevices:] // the first ones have the scenarios
	if i := slices.IndexFunc(rest, func(d *Device) bool { return d.Kind == Tablet }); i >= 0 {
		return rest[i]
	}
	if i := slices.IndexFunc(rest, func(d *Device) bool { return !d.Quiet }); i >= 0 {
		return rest[i]
	}
	return w.TV()
}

// Reticent returns a computer that never tells its addresses, nil in a world without one that is free for it.
func (w *World) Reticent() *Device {
	if d, _ := w.Earlier(); d != w.Laptop() && d != w.Kid() {
		return d
	}
	return nil
}

// Earlier returns a registrable domain the threat list learns of too late, and the one device that has it in Names: the
// first computer, in a world too small for one the laptop. The seeded history has every domain of a device.
func (w *World) Earlier() (d *Device, domain string) {
	d = w.Laptop()
	if i := slices.IndexFunc(w.Devices, func(d *Device) bool { return d.Kind == Computer }); i >= 0 {
		d = w.Devices[i]
	}
	shared := map[string]bool{}
	for _, other := range w.withGuest() {
		if other == d {
			continue
		}
		for _, domain := range other.Domains() {
			shared[domain] = true
		}
	}
	// The last one is asked for the least. Most domains of a device are its own.
	for _, own := range slices.Backward(d.Domains()) {
		if !shared[own] {
			return d, own
		}
	}
	panic("world: " + d.Name + " has no domain of its own")
}

// Search returns the real names Kid asks for, in a slice of its own: ones Safe Search redirects and ones it blocks.
// They are in no device's Names.
func (w *World) Search() []string {
	return []string{
		"www.google.com", "www.google.ch", "www.bing.com", "duckduckgo.com", "www.youtube.com", "m.youtube.com",
		"startpage.com", "www.startpage.com",
	}
}

// All returns Devices, without the guest, in a slice of its own.
func (w *World) All() []*Device { return slices.Clone(w.Devices) }

// Exists reports whether the fake internet has name (normalized): true for every name at or below a registrable domain
// of a device, a list, a scenario, PrivateRelay, OtherResolver, BlockedService, VPN, Rebind, ListedResolver,
// ListedEngine or a search provider Safe Search knows, false for the scenarios' NXDomains and for everything else.
func (w *World) Exists(name string) bool {
	domain, ok := behaviour.Registrable(name)
	return ok && w.known[domain]
}

// PTR returns the host name of the device, the guest, a twin or Silent with that IPv4 address ("wohnzimmer-tv.lan"),
// false for any other address. IPv6 ones are unknown as they are to a router: its DHCP never handed them out.
func (w *World) PTR(addr netip.Addr) (string, bool) {
	addr = addr.Unmap()
	for _, d := range w.named() {
		if d.V4 == addr {
			return d.Name + "." + LocalDomain, true
		}
	}
	return "", false
}

// LocalAddr returns the addresses of a device, the guest, the first of the twins or Silent by its name in the home
// network ("wohnzimmer-tv.lan"); v6 is the zero Addr when it has none. ok is false for any other name.
func (w *World) LocalAddr(name string) (v4, v6 netip.Addr, ok bool) {
	host, ok := strings.CutSuffix(name, "."+LocalDomain)
	if !ok {
		return netip.Addr{}, netip.Addr{}, false
	}
	for _, d := range w.named() {
		if d.Name == host {
			return d.V4, d.V6, true
		}
	}
	return netip.Addr{}, netip.Addr{}, false
}

func (w *World) withGuest() []*Device { return append(w.All(), w.Guest) }

// named returns every device the router has a name for.
func (w *World) named() []*Device { return append(append(w.withGuest(), w.Twins...), &Silent) }

// Addr4 returns the IPv4 address of an existing name, from 198.51.100.0/24. It depends on the name only, in every
// world; with so few addresses many names share one.
func Addr4(name string) netip.Addr {
	sum := sha256.Sum256([]byte(name))
	return netip.AddrFrom4([4]byte{198, 51, 100, sum[0]%254 + 1})
}

// Addr6 returns the IPv6 address of an existing name, from 2001:db8::/32. It depends on the name only, in every world.
func Addr6(name string) netip.Addr {
	sum := sha256.Sum256([]byte(name))
	addr := [16]byte{0x20, 0x01, 0x0d, 0xb8}
	copy(addr[4:], sum[:])
	return netip.AddrFrom16(addr)
}

// generator draws the parts of a world from one random stream and remembers what is taken.
type generator struct {
	r       *rand.Rand
	domains map[string]bool
	hosts   map[string]int // how many devices have this base name
	addrs   map[netip.Addr]bool
	macs    map[string]bool
}

// between returns a number from lo to hi, both included.
func (g *generator) between(lo, hi int) int {
	return lo + g.r.IntN(hi-lo+1)
}

func (g *generator) pick(words []string) string {
	return words[g.r.IntN(len(words))]
}

// some returns n different words in random order.
func (g *generator) some(words []string, n int) []string {
	picked := make([]string, n)
	for i, j := range g.r.Perm(len(words))[:n] {
		picked[i] = words[j]
	}
	return picked
}

// domain invents a registrable domain not given out before. The word lists allow for more than twice as many as
// the largest world takes.
func (g *generator) domain() string {
	for {
		d := g.pick(domainHeads) + g.pick(domainTails) + "-" + g.pick(domainNouns) + ".example"
		if !g.domains[d] {
			g.domains[d] = true
			return d
		}
	}
}

// host invents a host name under a new domain.
func (g *generator) host(labels []string) string {
	return g.pick(labels) + "." + g.domain()
}

// addr returns an IPv4 address of the home network not given out before.
func (g *generator) addr() netip.Addr {
	for {
		b := Prefix4.Addr().As4()
		b[3] = byte(g.between(firstHost, lastHost)) //nolint:gosec // fits
		a := netip.AddrFrom4(b)
		if !g.addrs[a] {
			g.addrs[a] = true
			return a
		}
	}
}

// mac returns a MAC address not given out before: a locally administered one, or one with a prefix of a vendor of
// such devices.
func (g *generator) mac(kind Kind) string {
	for {
		var prefix string
		if kind.randomMAC() {
			first := g.r.IntN(256)&^0x01 | 0x02 // not a group address, locally administered
			prefix = fmt.Sprintf("%02x:%02x:%02x", first, g.r.IntN(256), g.r.IntN(256))
		} else {
			prefix = g.pick(vendorPrefixes[kind])
		}
		mac := fmt.Sprintf("%s:%02x:%02x:%02x", prefix, g.r.IntN(256), g.r.IntN(256), g.r.IntN(256))
		if !g.macs[mac] {
			g.macs[mac] = true
			return mac
		}
	}
}

// deviceName returns a host name for a device, numbered from the second one of the same name on.
func (g *generator) deviceName(kind Kind, apple bool) string {
	names := deviceNames
	if apple {
		names = appleNames
	}
	base := g.pick(names[kind])
	g.hosts[base]++
	if n := g.hosts[base]; n > 1 {
		return base + "-" + strconv.Itoa(n)
	}
	return base
}

func (g *generator) device(name string, kind Kind, apple bool, popular []string) *Device {
	d := &Device{Name: name, Kind: kind, Quiet: kind.quiet(), Apple: apple, MAC: g.mac(kind), V4: g.addr()}
	if d.Quiet {
		d.CheckIn = g.host(checkInHosts)
		d.CheckInEvery = time.Duration(g.between(minCheckIn, maxCheckIn)) * time.Minute
		d.Names = append(d.Names, d.CheckIn)
	} else {
		d.V6 = d.addr6("stable")
	}
	labels, maxHosts := everydayHosts, 3
	var domains []string
	if d.Quiet {
		labels, maxHosts = quietHosts, 2
		for range g.between(1, 2) { // besides the check-in's
			domains = append(domains, g.domain())
		}
	} else {
		n := g.between(minDomains, maxDomains)
		domains = g.some(popular, n/3)
		for len(domains) < n {
			domains = append(domains, g.domain())
		}
		domains = g.some(domains, n) // mixes the popular ones in
	}
	for _, domain := range domains {
		for _, label := range g.some(labels, g.between(1, maxHosts)) {
			d.Names = append(d.Names, label+"."+domain)
		}
	}
	return d
}

func (g *generator) scenarios(threat string) Scenarios {
	s := Scenarios{
		Threat:         threat,
		NewDestination: g.host(quietHosts),
		LookupDomain:   g.domain(),
		Beacon:         g.host(quietHosts),
		FloodDomain:    g.domain(),
	}
	for range nxDomains {
		s.NXDomains = append(s.NXDomains, g.host(everydayHosts))
	}
	seen := map[string]bool{}
	for len(s.LookupNames) < lookupNames {
		name := g.hexLabel() + "." + s.LookupDomain
		// A random label may have too little entropy to count as data.
		if seen[name] || !behaviour.DataLabel(name, s.LookupDomain) {
			continue
		}
		seen[name] = true
		s.LookupNames = append(s.LookupNames, name)
	}
	s.Frozen = g.host(quietHosts) // drawn last: a kept database knows the names above
	for i := range burstNames {   // not drawn at all, for the same reason
		s.Burst = append(s.Burst, fmt.Sprintf("www.crawled-%d.example", i+1))
	}
	return s
}

// hexLabel returns lookupLabelLen random lower-case hex characters.
func (g *generator) hexLabel() string {
	const digits = "0123456789abcdef"
	b := make([]byte, lookupLabelLen)
	for i := range b {
		b[i] = digits[g.r.IntN(len(digits))]
	}
	return string(b)
}

// An invented domain is head + tail + "-" + noun: the first two make a word that means nothing, so no real company is
// hit. The only real names are those of searchProviders, PrivateRelay, OtherResolver, BlockedService and VPN.
var (
	domainHeads = []string{
		"balvo", "brumi", "corva", "dalmu", "drevo", "elspa", "farno", "fenvi", "galdo", "grunva",
		"harvu", "hovli", "ilmra", "jarvo", "jolmi", "kelvu", "krando", "lomvi", "lurpa", "marvu",
		"meldo", "nurvi", "olvra", "pelmo", "plinvu", "quorla", "ralvo", "rundi", "selvu", "skarmo",
		"talvi", "tromva", "ulmbo", "varnu", "veldi", "wolmra", "wumbro", "yarvi", "zelmu", "zorvi",
	}
	domainTails = []string{"bra", "dun", "fel", "gor", "lim", "mek", "nov", "pur", "rix", "tas"}
	domainNouns = []string{
		"arcade", "bank", "books", "chat", "cloud", "club", "codes", "cooking", "films", "fitness",
		"forum", "garden", "health", "hosting", "kino", "learning", "mail", "maps", "market", "media",
		"music", "news", "notes", "office", "photos", "podcast", "radio", "recipes", "reisen", "school",
		"search", "shop", "social", "sport", "stream", "tickets", "tools", "travel", "weather", "wetter",
	}
)

// The host labels of the names below a domain.
var (
	everydayHosts = []string{"www", "api", "cdn", "img", "static", "login", "app", "assets", "media", "push"}
	quietHosts    = []string{"api", "cloud", "firmware", "sync", "telemetry", "time", "update"}
	checkInHosts  = []string{"checkin", "heartbeat", "ping", "status"}
	adHosts       = []string{"ads", "banner", "beacon", "click", "metrics", "pixel", "stats", "track"}
	threatHosts   = []string{"account", "cdn", "download", "gate", "login", "panel", "secure", "verify"}
)

// What clients look for in the home network by themselves: a proxy configuration and announced services.
const (
	localProxy    = "wpad." + LocalDomain
	localServices = "_dns-sd._udp." + LocalDomain
)

// vendorPrefixes are the first halves of the MAC addresses by kind, of vendors that make such devices.
var vendorPrefixes = map[Kind][]string{
	TV:       {"8c:77:12", "00:a1:59", "5c:34:00", "18:89:47"}, // Samsung, LG, Hisense
	Sensor:   {"3c:61:05", "24:0a:c4", "a4:cf:12"},             // Espressif
	Camera:   {"e8:27:25", "f8:4d:fc", "ec:71:db"},             // Axis, Hikvision, Reolink
	Printer:  {"30:05:5c", "fc:3f:db", "f8:d0:27"},             // Brother, Hewlett Packard, Epson
	Speaker:  {"c4:38:75", "f0:f6:c1", "c8:7b:23"},             // Sonos, Bose
	Console:  {"e8:da:20", "ec:c4:0d", "fc:0f:e6", "fc:ca:40"}, // Nintendo, Sony
	Computer: {"fc:b3:bc", "fc:34:97", "f8:db:88"},             // Intel, ASUSTek, Dell
	Mesh:     {"90:9a:4a"},                                     // TP-Link
}

// appleNames are the host names of Apple devices, deviceNames those of all others. No name is in two lists or ends in
// a number: the numbering of repeats could then give one twice. workLaptop and guestName are in none for the same
// reason, nor are meshName and watchName.
var appleNames = map[Kind][]string{
	Laptop: {"macbook-anna", "macbook-jonas", "macbook-buero", "macbook-mia"},
	Phone:  {"iphone-anna", "iphone-jonas", "iphone-mia", "iphone-papa", "iphone-mama"},
	Tablet: {"ipad-kinder", "ipad-kueche", "ipad-oma", "ipad-wohnzimmer"},
}

var deviceNames = map[Kind][]string{
	Laptop:   {"laptop-anna", "laptop-jonas", "notebook-buero", "schul-laptop", "notebook-mia"},
	Phone:    {"handy-anna", "handy-jonas", "phone-mia", "handy-papa", "handy-mama", "phone-lukas"},
	TV:       {"wohnzimmer-tv", "schlafzimmer-tv", "kitchen-tv", "keller-tv", "gaestezimmer-tv"},
	Sensor:   {"temperatur-balkon", "feuchte-keller", "rauchmelder-flur", "door-sensor", "bewegung-garage"},
	Camera:   {"kamera-eingang", "garden-cam", "kamera-garage", "baby-cam", "kamera-terrasse"},
	Printer:  {"drucker-buero", "office-printer", "fotodrucker", "drucker-keller"},
	Speaker:  {"kueche-lautsprecher", "bad-lautsprecher", "bedroom-speaker", "patio-speaker"},
	Tablet:   {"tablet-kinder", "tablet-kueche", "tablet-oma", "family-tablet"},
	Console:  {"spielkonsole", "game-console", "konsole-keller", "konsole-kinderzimmer"},
	Computer: {"pc-buero", "gaming-pc", "family-pc", "pc-werkstatt", "desktop-jonas"},
}

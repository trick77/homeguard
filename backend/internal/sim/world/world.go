// Package world invents the home network and the internet the traffic simulator works with: the devices, the names
// they ask for, what is on the block lists and the names of the staged scenarios. It is a pure function of a seed and
// a device count, so every part of the simulator, and every run, sees the same world. It does no I/O.
package world

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strconv"

	"github.com/trick77/homeguard/internal/behaviour"
)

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
	lookupLabelLen = 32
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
)

// quiet says whether devices of this kind rarely ask for anything new.
func (k Kind) quiet() bool {
	return k == Sensor || k == Camera || k == Printer
}

// Device is one simulated client.
type Device struct {
	Name  string     // host name, one label, e.g. "wohnzimmer-tv"; its PTR name is Name + ".lan"
	Addr  netip.Addr // the source address it sends from
	Kind  Kind
	Quiet bool     // sensor, camera, printer: rarely asks for anything new
	Names []string // full host names it asks for in everyday life (normalized: lower case, no trailing dot)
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
}

// World is the simulated home network and the part of the internet it talks to. It is read-only after New and then
// safe for concurrent use.
type World struct {
	Devices     []*Device // the IPv4 devices; the first four are laptop, phone, TV and sensor
	V6          *Device   // one more device, at ::1; nil when the caller dropped it for a host without IPv6 loopback
	AdNames     []string  // host names on the ads list, under domains of their own
	ThreatNames []string  // host names on the threat list, under domains of their own
	Scenarios   Scenarios

	known map[string]bool // the registrable domains that exist
}

// New invents the world of a seed with that many IPv4 devices. The same arguments always give the same world.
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
	}
	popular := make([]string, popularDomains)
	for i := range popular {
		popular[i] = g.domain()
	}

	w := &World{known: map[string]bool{}}
	kinds := []Kind{Laptop, Phone, TV, Sensor, Camera, Printer, Speaker, Tablet, Console, Computer}
	for i := range devices {
		w.Devices = append(w.Devices, g.device(kinds[i%len(kinds)], g.addr(), popular))
	}
	w.V6 = g.device(Computer, netip.IPv6Loopback(), popular)
	for range adNames {
		w.AdNames = append(w.AdNames, g.host(adHosts))
	}
	for range threatNames {
		w.ThreatNames = append(w.ThreatNames, g.host(threatHosts))
	}
	w.Scenarios = g.scenarios(w.ThreatNames[0])

	for _, d := range w.All() {
		w.know(d.Names...)
	}
	w.know(w.AdNames...)
	w.know(w.ThreatNames...)
	s := &w.Scenarios
	w.know(s.NewDestination, s.Beacon, s.LookupDomain, s.FloodDomain)
	return w, nil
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

// Phone returns the device that asks for the scenarios' Threat.
func (w *World) Phone() *Device { return w.Devices[1] }

// TV returns the device that asks for the scenarios' Beacon.
func (w *World) TV() *Device { return w.Devices[2] }

// Sensor returns the device that asks for the scenarios' NewDestination.
func (w *World) Sensor() *Device { return w.Devices[3] }

// All returns Devices followed by V6 unless that is nil, in a slice of its own.
func (w *World) All() []*Device {
	all := make([]*Device, 0, len(w.Devices)+1)
	all = append(all, w.Devices...)
	if w.V6 != nil {
		all = append(all, w.V6)
	}
	return all
}

// Exists reports whether the fake internet has name (normalized): true for every name at or below a registrable domain
// of a device, a list or a scenario, false for the scenarios' NXDomains and for what the world did not invent.
func (w *World) Exists(name string) bool {
	domain, ok := behaviour.Registrable(name)
	return ok && w.known[domain]
}

// PTR returns the host name of the device with that address ("wohnzimmer-tv.lan"), false for an address of no device.
func (w *World) PTR(addr netip.Addr) (string, bool) {
	addr = addr.Unmap()
	for _, d := range w.All() {
		if d.Addr == addr {
			return d.Name + ".lan", true
		}
	}
	return "", false
}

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

// addr returns a loopback address not given out before; never 127.0.0.1, which is the host itself.
func (g *generator) addr() netip.Addr {
	for {
		c, d := byte(g.between(1, 250)), byte(g.between(1, 250)) //nolint:gosec // both fit
		a := netip.AddrFrom4([4]byte{127, 0, c, d})
		if !g.addrs[a] {
			g.addrs[a] = true
			return a
		}
	}
}

// deviceName returns a host name for a device, numbered from the second one of the same name on.
func (g *generator) deviceName(kind Kind) string {
	base := g.pick(deviceNames[kind])
	g.hosts[base]++
	if n := g.hosts[base]; n > 1 {
		return base + "-" + strconv.Itoa(n)
	}
	return base
}

func (g *generator) device(kind Kind, addr netip.Addr, popular []string) *Device {
	d := &Device{Name: g.deviceName(kind), Addr: addr, Kind: kind, Quiet: kind.quiet()}
	labels, maxHosts := everydayHosts, 3
	var domains []string
	if d.Quiet {
		labels, maxHosts = quietHosts, 2
		for range g.between(2, 3) {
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

// A domain is head + tail + "-" + noun: the first two make a word that means nothing, so no real company is hit.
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
	adHosts       = []string{"ads", "banner", "beacon", "click", "metrics", "pixel", "stats", "track"}
	threatHosts   = []string{"account", "cdn", "download", "gate", "login", "panel", "secure", "verify"}
)

// deviceNames are the host names by kind. No name is in two kinds or ends in a number: the numbering of repeats could
// then give one twice.
var deviceNames = map[Kind][]string{
	Laptop:   {"laptop-anna", "laptop-jonas", "notebook-buero", "work-laptop", "schul-laptop", "notebook-mia"},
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

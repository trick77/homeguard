package world

import (
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/behaviour"
)

func mustNew(t *testing.T, seed int64, devices int) *World {
	t.Helper()
	w, err := New(seed, devices)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// eachWorld runs check on worlds of every size with a few seeds.
func eachWorld(t *testing.T, check func(t *testing.T, w *World, devices int)) {
	t.Helper()
	for _, devices := range []int{4, 12, 200} {
		for _, seed := range []int64{-7, 0, 1, 42} {
			check(t, mustNew(t, seed, devices), devices)
		}
	}
}

func registrable(t *testing.T, name string) string {
	t.Helper()
	domain, ok := behaviour.Registrable(name)
	if !ok {
		t.Fatalf("%q has no registrable domain", name)
	}
	return domain
}

func TestNew_deterministic(t *testing.T) {
	for _, devices := range []int{4, 12, 200} {
		a, b := mustNew(t, 42, devices), mustNew(t, 42, devices)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%d devices: same seed, different worlds", devices)
		}
		if c := mustNew(t, 43, devices); reflect.DeepEqual(a.Devices, c.Devices) ||
			reflect.DeepEqual(a.Scenarios, c.Scenarios) {
			t.Errorf("%d devices: different seeds, same content", devices)
		}
	}
}

func TestNew_deviceCount(t *testing.T) {
	for _, devices := range []int{-1, 0, 3, 201} {
		if w, err := New(1, devices); err == nil || w != nil {
			t.Errorf("New(1, %d) = %v, %v, want an error", devices, w, err)
		}
	}
	eachWorld(t, func(t *testing.T, w *World, devices int) {
		if len(w.Devices) != devices {
			t.Errorf("%d devices, want %d", len(w.Devices), devices)
		}
		all := w.All()
		if len(all) != devices+1 || all[devices] != w.V6 || !slices.Equal(all[:devices], w.Devices) {
			t.Errorf("All() is not Devices followed by V6")
		}
	})
}

func TestAll_withoutV6(t *testing.T) {
	w := mustNew(t, 1, 12)
	w.V6 = nil
	if !slices.Equal(w.All(), w.Devices) {
		t.Error("All() is not Devices alone")
	}
	if got, ok := w.PTR(netip.IPv6Loopback()); ok {
		t.Errorf("PTR(::1) = %q, want none", got)
	}
}

func TestDevices_kinds(t *testing.T) {
	kinds := []Kind{Laptop, Phone, TV, Sensor, Camera, Printer, Speaker, Tablet, Console, Computer}
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		for i, d := range w.Devices {
			if want := kinds[i%len(kinds)]; d.Kind != want {
				t.Errorf("device %d is a %s, want %s", i, d.Kind, want)
			}
		}
		for want, d := range map[Kind]*Device{
			Laptop: w.Laptop(), Phone: w.Phone(), TV: w.TV(), Sensor: w.Sensor(), Computer: w.V6,
		} {
			if d.Kind != want {
				t.Errorf("%s is a %s, want %s", d.Name, d.Kind, want)
			}
		}
		for _, d := range w.All() {
			if want := d.Kind == Sensor || d.Kind == Camera || d.Kind == Printer; d.Quiet != want {
				t.Errorf("%s (%s): Quiet = %v", d.Name, d.Kind, d.Quiet)
			}
		}
	})
}

func TestDevices_namesAndAddresses(t *testing.T) {
	label := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		names, addrs := map[string]bool{}, map[netip.Addr]bool{}
		for _, d := range w.All() {
			if names[d.Name] || addrs[d.Addr] {
				t.Errorf("%s at %s: name or address given twice", d.Name, d.Addr)
			}
			names[d.Name], addrs[d.Addr] = true, true
			if !label.MatchString(d.Name) {
				t.Errorf("%q is not a host label", d.Name)
			}
		}
		for _, d := range w.Devices {
			b := d.Addr.As4()
			if b[0] != 127 || b[1] != 0 || b[2] < 1 || b[2] > 250 || b[3] < 1 || b[3] > 250 {
				t.Errorf("%s has address %s", d.Name, d.Addr)
			}
		}
		if w.V6.Addr != netip.IPv6Loopback() {
			t.Errorf("V6 has address %s", w.V6.Addr)
		}
	})
}

func TestDevices_domains(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		users := map[string]int{}
		for _, d := range w.All() {
			for _, domain := range d.Domains() {
				users[domain]++
			}
		}
		for _, d := range w.All() {
			hosts, seen := map[string]int{}, map[string]bool{}
			for _, name := range d.Names {
				if seen[name] {
					t.Errorf("%s has %s twice", d.Name, name)
				}
				seen[name] = true
				hosts[registrable(t, name)]++
			}
			domains := d.Domains()
			if len(domains) != len(hosts) {
				t.Errorf("%s: Domains() has %d entries, want %d", d.Name, len(domains), len(hosts))
			}
			lo, hi, maxHosts := 40, 60, 3
			if d.Quiet {
				lo, hi, maxHosts = 2, 3, 2
			}
			if len(domains) < lo || len(domains) > hi {
				t.Errorf("%s (%s) has %d domains, want %d to %d", d.Name, d.Kind, len(domains), lo, hi)
			}
			own := 0
			for _, domain := range domains {
				if hosts[domain] < 1 || hosts[domain] > maxHosts {
					t.Errorf("%s has %d hosts under %s", d.Name, hosts[domain], domain)
				}
				if users[domain] == 1 {
					own++
				}
			}
			if d.Quiet && own != len(domains) {
				t.Errorf("%s (%s) shares a domain", d.Name, d.Kind)
			}
			if own*2 < len(domains) {
				t.Errorf("%s has only %d of %d domains to itself", d.Name, own, len(domains))
			}
		}
	})
}

func TestDomains_order(t *testing.T) {
	d := &Device{Names: []string{"www.b.example", "api.a.example", "cdn.b.example", "a.example", "nodomain"}}
	if got, want := d.Domains(), []string{"b.example", "a.example"}; !slices.Equal(got, want) {
		t.Errorf("Domains() = %v, want %v", got, want)
	}
}

func TestNames_wellFormed(t *testing.T) {
	valid := regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+example$`)
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		s := w.Scenarios
		names := slices.Concat(w.AdNames, w.ThreatNames, s.NXDomains, s.LookupNames,
			[]string{s.Threat, s.NewDestination, s.LookupDomain, s.Beacon, s.FloodDomain})
		for _, d := range w.All() {
			names = append(names, d.Names...)
		}
		for _, name := range names {
			registrable(t, name)
			if !valid.MatchString(name) {
				t.Errorf("%q is not a normalized name in .example", name)
			}
		}
		for _, domain := range []string{s.LookupDomain, s.FloodDomain} {
			if registrable(t, domain) != domain {
				t.Errorf("%q is not a registrable domain", domain)
			}
		}
	})
}

// Every list entry and every scenario has a domain of its own, which no device asks for in everyday life.
func TestScenarios_disjoint(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		s := w.Scenarios
		if len(w.AdNames) != 20 || len(w.ThreatNames) != 10 || len(s.NXDomains) != 40 {
			t.Errorf("%d ad names, %d threat names, %d NXDomains", len(w.AdNames), len(w.ThreatNames), len(s.NXDomains))
		}
		if s.Threat != w.ThreatNames[0] {
			t.Errorf("Threat = %q, want %q", s.Threat, w.ThreatNames[0])
		}
		taken := map[string]string{}
		for _, d := range w.All() {
			for _, domain := range d.Domains() {
				taken[domain] = d.Name
			}
		}
		claim := func(owner string, names ...string) {
			for _, name := range names {
				domain := registrable(t, name)
				if other, ok := taken[domain]; ok {
					t.Errorf("%s of %s is taken by %s", domain, owner, other)
				}
				taken[domain] = owner
			}
		}
		claim("AdNames", w.AdNames...)
		claim("ThreatNames", w.ThreatNames...)
		claim("NXDomains", s.NXDomains...)
		claim("NewDestination", s.NewDestination)
		claim("LookupDomain", s.LookupDomain)
		claim("Beacon", s.Beacon)
		claim("FloodDomain", s.FloodDomain)
	})
}

func TestScenarios_lookupNames(t *testing.T) {
	label := regexp.MustCompile(`^[0-9a-f]{32}$`)
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		s := w.Scenarios
		seen := map[string]bool{}
		for _, name := range s.LookupNames {
			seen[name] = true
			prefix, ok := strings.CutSuffix(name, "."+s.LookupDomain)
			if !ok || !label.MatchString(prefix) {
				t.Errorf("%q is not 32 hex characters under %s", name, s.LookupDomain)
			}
			if !behaviour.DataLabel(name, s.LookupDomain) {
				t.Errorf("%q does not count as data", name)
			}
		}
		if len(s.LookupNames) != 50 || len(seen) != 50 {
			t.Errorf("%d lookup names, %d distinct, want 50", len(s.LookupNames), len(seen))
		}
	})
}

func TestExists(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		s := w.Scenarios
		yes := slices.Concat(w.AdNames, w.ThreatNames, s.LookupNames,
			[]string{s.Threat, s.NewDestination, s.Beacon, s.LookupDomain, s.FloodDomain, "17." + s.FloodDomain})
		for _, d := range w.All() {
			yes = append(yes, d.Names...)
			yes = append(yes, d.Domains()...)
		}
		for _, name := range yes {
			if !w.Exists(name) {
				t.Errorf("Exists(%q) = false", name)
			}
		}
		no := append([]string{"", "example", "localhost", "www.unknown.example", "127.0.0.1", "1.0.0.127.in-addr.arpa",
			w.Phone().Name + ".lan"}, s.NXDomains...)
		for _, name := range no {
			if w.Exists(name) {
				t.Errorf("Exists(%q) = true", name)
			}
		}
	})
}

func TestPTR(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		for _, d := range w.All() {
			if got, ok := w.PTR(d.Addr); !ok || got != d.Name+".lan" {
				t.Errorf("PTR(%s) = %q, %v, want %s.lan", d.Addr, got, ok, d.Name)
			}
		}
		for _, addr := range []netip.Addr{{}, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("2001:db8::1")} {
			if got, ok := w.PTR(addr); ok || got != "" {
				t.Errorf("PTR(%s) = %q, %v, want none", addr, got, ok)
			}
		}
	})
}

func TestAddr(t *testing.T) {
	net4, net6 := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")
	seen4, seen6 := map[netip.Addr]bool{}, map[netip.Addr]bool{}
	names := mustNew(t, 1, 12).Laptop().Names
	for _, name := range names {
		a4, a6 := Addr4(name), Addr6(name)
		if !net4.Contains(a4) || !net6.Contains(a6) {
			t.Errorf("%s has addresses %s and %s", name, a4, a6)
		}
		if a4 != Addr4(name) || a6 != Addr6(name) {
			t.Errorf("%s: addresses change", name)
		}
		seen4[a4], seen6[a6] = true, true
	}
	if len(seen4) < 2 || len(seen6) != len(names) {
		t.Errorf("%d names have %d IPv4 and %d IPv6 addresses", len(names), len(seen4), len(seen6))
	}
	// Pinned: an address must not change between runs or versions.
	if got := Addr4("www.pinned.example").String(); got != "198.51.100.173" {
		t.Errorf("Addr4 = %s", got)
	}
	if got := Addr6("www.pinned.example").String(); got != "2001:db8:acba:283d:f5bb:8aca:8108:43e" {
		t.Errorf("Addr6 = %s", got)
	}
}

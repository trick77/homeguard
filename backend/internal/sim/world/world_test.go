package world

import (
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/identify"
	"github.com/trick77/homeguard/internal/oui"
	"github.com/trick77/homeguard/internal/owndns"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/vpnapi"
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
		if !slices.Equal(all, w.Devices) || slices.Contains(all, w.Guest) {
			t.Errorf("All() is not Devices alone")
		}
		if all[0] = nil; w.Devices[0] == nil {
			t.Errorf("All() is not a slice of its own")
		}
	})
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
			Laptop: w.Laptop(), Phone: w.Phone(), TV: w.TV(), Sensor: w.Sensor(),
		} {
			if d.Kind != want {
				t.Errorf("%s is a %s, want %s", d.Name, d.Kind, want)
			}
		}
		if w.Guest.Kind != Phone {
			t.Errorf("the guest is a %s", w.Guest.Kind)
		}
		if !w.Phone().Apple {
			t.Errorf("%s is no Apple device", w.Phone().Name)
		}
		for _, d := range w.All() {
			if d.Apple && d.Kind != Phone && d.Kind != Tablet && d.Kind != Laptop {
				t.Errorf("%s (%s) is an Apple device", d.Name, d.Kind)
			}
			if d.Kind == Phone || d.Kind == Tablet || d.Kind == Laptop {
				prefix, _, _ := strings.Cut(d.Name, "-")
				if apple := slices.Contains([]string{"iphone", "ipad", "macbook"}, prefix); apple != d.Apple {
					t.Errorf("%s: Apple = %v", d.Name, d.Apple)
				}
			}
			if want := d.Kind == Sensor || d.Kind == Camera || d.Kind == Printer; d.Quiet != want {
				t.Errorf("%s (%s): Quiet = %v", d.Name, d.Kind, d.Quiet)
			}
		}
	})
}

func TestDevices_namesAndAddresses(t *testing.T) {
	label := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		names, macs := map[string]bool{Silent.Name: true}, map[string]bool{Silent.MAC: true}
		addrs := map[netip.Addr]bool{Router4: true, Router6: true, Silent.V4: true}
		for _, d := range w.withGuest() {
			if names[d.Name] || macs[d.MAC] {
				t.Errorf("%s with %s: name or MAC given twice", d.Name, d.MAC)
			}
			names[d.Name], macs[d.MAC] = true, true
			if !label.MatchString(d.Name) {
				t.Errorf("%q is not a host label", d.Name)
			}
			if b := d.V4.As4(); !Prefix4.Contains(d.V4) || b[3] < 20 || b[3] > 250 {
				t.Errorf("%s has address %s", d.Name, d.V4)
			}
			want := []netip.Addr{d.V4}
			if d.Quiet {
				if d.V6.IsValid() {
					t.Errorf("%s (%s) has the IPv6 address %s", d.Name, d.Kind, d.V6)
				}
			} else {
				want = append(want, d.V6)
			}
			if got := d.Addrs(); !slices.Equal(got, want) {
				t.Errorf("%s: Addrs() = %v, want %v", d.Name, got, want)
			}
			for n := range 10 {
				temp := d.Temp(n)
				if temp != d.Temp(n) || temp.IsValid() != d.Apple {
					t.Errorf("%s: Temp(%d) = %s, Apple = %v", d.Name, n, temp, d.Apple)
				}
				if d.Apple {
					want = append(want, temp)
				}
			}
			for _, addr := range want {
				if addrs[addr] {
					t.Errorf("%s has %s, which is taken", d.Name, addr)
				}
				addrs[addr] = true
				if !Prefix4.Contains(addr) && !Prefix6.Contains(addr) {
					t.Errorf("%s has %s, which is not in the home network", d.Name, addr)
				}
			}
		}
	})
}

func TestDevices_macs(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		for _, d := range w.withGuest() {
			if hw, err := net.ParseMAC(d.MAC); err != nil || hw.String() != d.MAC || hw[0]&1 != 0 {
				t.Errorf("%s has MAC %q", d.Name, d.MAC)
			}
			random := d.Kind == Phone || d.Kind == Tablet || d.Kind == Laptop
			if _, ok := oui.Vendor(d.MAC); oui.Random(d.MAC) != random || ok == random {
				t.Errorf("%s (%s) has MAC %s: random = %v, vendor known = %v",
					d.Name, d.Kind, d.MAC, oui.Random(d.MAC), ok)
			}
		}
	})
	for kind, prefixes := range vendorPrefixes {
		for _, prefix := range prefixes {
			if _, ok := oui.Vendor(prefix + ":00:00:01"); !ok {
				t.Errorf("%s: no vendor has the prefix %s", kind, prefix)
			}
		}
	}
}

func TestDevices_nameLists(t *testing.T) {
	seen := map[string]bool{workLaptop: true, guestName: true}
	for _, lists := range []map[Kind][]string{appleNames, deviceNames} {
		for kind, names := range lists {
			for _, name := range names {
				if seen[name] || strings.ContainsAny(name[len(name)-1:], "0123456789") {
					t.Errorf("%s: %q is in two lists or ends in a number", kind, name)
				}
				seen[name] = true
			}
		}
	}
}

func TestDevices_checkIn(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		for _, d := range w.withGuest() {
			if !d.Quiet {
				if d.CheckIn != "" || d.CheckInEvery != 0 {
					t.Errorf("%s (%s) checks in at %q every %s", d.Name, d.Kind, d.CheckIn, d.CheckInEvery)
				}
				continue
			}
			if d.CheckInEvery < 5*time.Minute || d.CheckInEvery > 30*time.Minute {
				t.Errorf("%s checks in every %s", d.Name, d.CheckInEvery)
			}
			var same []string
			for _, name := range d.Names {
				if registrable(t, name) == registrable(t, d.CheckIn) {
					same = append(same, name)
				}
			}
			if !slices.Equal(same, []string{d.CheckIn}) {
				t.Errorf("%s has %v under the domain of its check-in %s", d.Name, same, d.CheckIn)
			}
		}
	})
}

func TestLocal(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		var want []string
		for _, d := range w.Devices {
			want = append(want, d.Name+".lan")
		}
		if want = append(want, "wpad.lan", "_dns-sd._udp.lan"); !slices.Equal(w.Local, want) {
			t.Errorf("Local = %v, want %v", w.Local, want)
		}
		for _, d := range w.withGuest() {
			if v4, v6, ok := w.LocalAddr(d.Name + ".lan"); !ok || v4 != d.V4 || v6 != d.V6 {
				t.Errorf("LocalAddr(%s.lan) = %s, %s, %v, want %s, %s", d.Name, v4, v6, ok, d.V4, d.V6)
			}
		}
		for _, name := range []string{"", "lan", ".lan", "wpad.lan", "_dns-sd._udp.lan", w.Phone().Name, w.Phone().Names[0]} {
			if v4, v6, ok := w.LocalAddr(name); ok || v4.IsValid() || v6.IsValid() {
				t.Errorf("LocalAddr(%q) = %s, %s, %v, want none", name, v4, v6, ok)
			}
		}
	})
}

func TestDevices_domains(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		users := map[string]int{}
		for _, d := range w.withGuest() {
			for _, domain := range d.Domains() {
				users[domain]++
			}
		}
		for _, d := range w.withGuest() {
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
		names := slices.Concat(w.AdNames, w.ThreatNames, s.NXDomains, s.LookupNames, s.Burst,
			[]string{s.Threat, s.NewDestination, s.LookupDomain, s.Beacon, s.FloodDomain, s.Frozen})
		for _, d := range w.withGuest() {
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
		for _, d := range w.withGuest() {
			for _, domain := range d.Domains() {
				taken[domain] = d.Name
			}
			if d.Quiet {
				taken[registrable(t, d.CheckIn)] = d.Name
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
		claim("Frozen", s.Frozen)
		claim("Burst", s.Burst...)
	})
}

func TestEarlier(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, devices int) {
		want := Computer
		if devices < 10 {
			want = Laptop
		}
		d, domain := w.Earlier()
		if d.Kind != want || !slices.Contains(w.Devices, d) {
			t.Errorf("%d devices: %s is a %s, want a %s", devices, d.Name, d.Kind, want)
		}
		for _, other := range w.withGuest() {
			if has := slices.Contains(other.Domains(), domain); has != (other == d) {
				t.Errorf("%d devices: %s has %s: %v, want %s alone to", devices, other.Name, domain, has, d.Name)
			}
		}
	})
}

func TestOwnDNS(t *testing.T) {
	w := mustNew(t, 1, 4)
	for _, name := range []string{PrivateRelay, OtherResolver} {
		if _, _, ok := owndns.Find(name); !ok || !w.Exists(name) {
			t.Errorf("%s: known to the product %v, exists %v", name, ok, w.Exists(name))
		}
	}
	if _, ok := vpnapi.Find(VPN); !ok || !w.Exists(VPN) {
		t.Errorf("%s: known to the product %v, exists %v", VPN, ok, w.Exists(VPN))
	}
}

// Known to the product, a name would be refused without its list.
func TestListed(t *testing.T) {
	w := mustNew(t, 1, 4)
	if _, _, ok := owndns.Find(ListedResolver); ok || !w.Exists(ListedResolver) {
		t.Errorf("%s: known to the product %v, exists %v", ListedResolver, ok, w.Exists(ListedResolver))
	}
	if ok := behaviour.Under(ListedEngine, safesearch.Entries().Blocked); ok || !w.Exists(ListedEngine) {
		t.Errorf("%s: known to the product %v, exists %v", ListedEngine, ok, w.Exists(ListedEngine))
	}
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
		yes := slices.Concat(w.AdNames, w.ThreatNames, s.LookupNames, s.Burst,
			[]string{s.Threat, s.NewDestination, s.Beacon, s.LookupDomain, s.FloodDomain, "17." + s.FloodDomain, s.Frozen})
		for _, d := range w.withGuest() {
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

func TestExists_searchProviders(t *testing.T) {
	w := mustNew(t, 1, 4)
	yes := []string{"www.google.ch", "forcesafesearch.google.com", "youtubei.googleapis.com", "restrict.youtube.com",
		"restrictmoderate.youtube.com", "www.startpage.com"}
	for _, level := range []string{safesearch.YouTubeModerate, safesearch.YouTubeStrict} {
		for name, target := range safesearch.Redirects(safesearch.Choice{Search: true, YouTube: level}) {
			yes = append(yes, name, target)
		}
	}
	for _, name := range append(yes, safesearch.Entries().Blocked...) {
		if !w.Exists(name) {
			t.Errorf("Exists(%q) = false", name)
		}
	}
}

func TestSearch(t *testing.T) {
	redirects := safesearch.Redirects(safesearch.Choice{Search: true, YouTube: safesearch.YouTubeModerate})
	redirected, blocked := 0, 0
	for _, name := range mustNew(t, 1, 4).Search() {
		switch {
		case redirects[name] != "":
			redirected++
		case behaviour.Under(name, safesearch.Entries().Blocked):
			blocked++
		default:
			t.Errorf("Safe Search does not know %s", name)
		}
	}
	if redirected == 0 || blocked == 0 {
		t.Errorf("%d names redirected, %d blocked, want some of both", redirected, blocked)
	}
}

func TestKid(t *testing.T) {
	for devices, want := range map[int]Kind{4: TV, 6: TV, 7: Speaker, 8: Tablet, 12: Tablet, 200: Tablet} {
		for _, seed := range []int64{-7, 0, 1, 42} {
			w := mustNew(t, seed, devices)
			kid := w.Kid()
			if kid.Kind != want || !slices.Contains(w.Devices, kid) {
				t.Errorf("seed %d, %d devices: %s is a %s, want a %s", seed, devices, kid.Name, kid.Kind, want)
			}
			if again := mustNew(t, seed, devices).Kid(); again.Name != kid.Name {
				t.Errorf("seed %d, %d devices: %s, then %s", seed, devices, kid.Name, again.Name)
			}
		}
	}
}

func TestTwins(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		names, macs, addrs := map[string]int{}, map[string]bool{}, map[netip.Addr]bool{}
		for _, d := range w.named() {
			if macs[d.MAC] || addrs[d.V4] {
				t.Errorf("%s with %s and %s: MAC or address given twice", d.Name, d.MAC, d.V4)
			}
			macs[d.MAC], addrs[d.V4] = true, true
			names[d.Name]++
		}
		for name, n := range names {
			if want := map[string]int{meshName: 3, watchName: 2}[name]; n != max(want, 1) {
				t.Errorf("%d devices are called %s, want %d", n, name, max(want, 1))
			}
		}
		for _, d := range w.Twins {
			if len(d.Names) < 2 || !w.Exists(d.Names[0]) {
				t.Errorf("%s asks for %q", d.Name, d.Names)
			}
		}
	})
}

func TestUnnamed(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		for _, d := range Unnamed {
			if name, ok := w.PTR(d.V4); ok {
				t.Errorf("%s is called %s", d.V4, name)
			}
			for _, other := range w.named() {
				if other.V4 == d.V4 || other.MAC == d.MAC {
					t.Errorf("%s has an address of %s", d.V4, other.Name)
				}
			}
			if !w.Exists(d.Names[0]) {
				t.Errorf("%s does not exist", d.Names[0])
			}
		}
	})
	// The product can tell what the first one is, and nothing about the second.
	for i, want := range []bool{true, false} {
		if got := slices.ContainsFunc(identify.Hints(), func(h identify.Hint) bool {
			return slices.Contains(Unnamed[i].Names, h.Name)
		}); got != want {
			t.Errorf("device %d looks up what tells its platform: %v, want %v", i, got, want)
		}
	}
}

func TestPTR(t *testing.T) {
	eachWorld(t, func(t *testing.T, w *World, _ int) {
		for _, d := range w.named() {
			for _, addr := range []netip.Addr{d.V4, netip.AddrFrom16(d.V4.As16())} {
				if got, ok := w.PTR(addr); !ok || got != d.Name+".lan" {
					t.Errorf("PTR(%s) = %q, %v, want %s.lan", addr, got, ok, d.Name)
				}
			}
		}
		for _, addr := range []netip.Addr{
			{}, Router4, w.Phone().V6, w.Phone().Temp(0), netip.MustParseAddr("192.168.1.251"), netip.MustParseAddr("127.0.0.1"),
		} {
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

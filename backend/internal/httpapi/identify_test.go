package httpapi

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/identify"
)

func identified(f *fixture, path string) identifyBody {
	f.t.Helper()
	return parse[identifyBody](f.t, f.call("POST", path, "", 200))
}

func TestIdentify(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.168.1.99', 1, ?)`, at(8*24*time.Hour))
	f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries) VALUES
		(1, 'rare.example', 1, 1, 1), (1, 'often.example', 1, 1, 9), (2, 'other.example', 1, 1, 99)`)
	f.query(time.Hour, 1, "captive.apple.com", "allowed", "", nil)
	f.query(time.Minute, 1, "captive.apple.com", "allowed", "", nil)
	f.query(time.Minute, 1, "www.captive.apple.com", "allowed", "", nil)
	f.query(time.Minute, 2, "connectivitycheck.android.com", "allowed", "", nil)
	f.identified = identify.Result{
		Asked: []netip.Addr{netip.MustParseAddr("192.168.1.10")}, Answered: true, MAC: "00:00:0c:01:02:03",
		Claims:   []identify.Claim{{Source: identify.SourceUPnP, Name: "TV", Maker: "Maker", Model: "X1"}},
		Services: []string{"_airplay._tcp"}, Ports: []identify.Port{{Port: 22, Service: "SSH"}},
	}

	got := identified(f, "devices/1/identify")
	want := identifyBody{
		Evidence: identify.Evidence{
			Answered: true, MAC: "00:00:0c:01:02:03", Name: got.Name,
			Claims: f.identified.Claims, Services: []string{"_airplay._tcp"}, Ports: f.identified.Ports,
			Hints:   []identify.Hint{{Name: "captive.apple.com", Hint: "Apple"}},
			Domains: []string{"often.example", "rare.example"},
		},
		Asked: []string{"192.168.1.10"}, Vendor: "Cisco Systems, Inc", AskedAt: new(f.now.UTC()),
		Guess: &guessBody{Label: "Maker X1", Kind: "tv", Source: "upnp"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("identified = %+v, want %+v", got, want)
	}
	// It is remembered, and in the list.
	want.Asked = nil
	if got := parse[identifyBody](t, f.call("GET", "devices/1/identify", "", 200)); !reflect.DeepEqual(got, want) {
		t.Errorf("stored = %+v, want %+v", got, want)
	}
	for _, d := range parse[devicesBody](t, f.call("GET", "devices", "", 200)).Devices {
		if d.ID == 1 != (d.Guess != nil) || d.ID == 1 && *d.Guess != *want.Guess {
			t.Errorf("device %d: guess = %+v", d.ID, d.Guess)
		}
	}
	// The latest first, and none that may be another device's by now.
	ips := []netip.Addr{netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("192.168.1.10")}
	if !slices.Equal(f.identifyIPs, ips) {
		t.Errorf("asked at %v, want %v", f.identifyIPs, ips)
	}
}

func TestIdentify_addressOfAnother(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.macs()
	v4, v6 := netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("2001:db8::10")
	const own, others, unknown = "02:00:00:00:00:03", "02:00:00:00:00:02", "02:00:00:00:00:99"
	for _, tt := range []struct {
		name string
		mac  string // at v4, "" for not in the neighbour table
		want []netip.Addr
	}{
		{"not known", "", []netip.Addr{v6, v4}},
		{"one of its own", own, []netip.Addr{v6, v4}},
		{"another device's", others, []netip.Addr{v6}},
		{"of nobody that ever asked", unknown, []netip.Addr{v6}},
	} {
		f.visible = map[netip.Addr]string{}
		if tt.mac != "" {
			f.visible[v4] = tt.mac
		}
		identified(f, "devices/1/identify")
		if !slices.Equal(f.identifyIPs, tt.want) {
			t.Errorf("%s: asked at %v, want %v", tt.name, f.identifyIPs, tt.want)
		}
	}

	// A device that was only ever known by its address may turn out to have a MAC.
	f.exec(`DELETE FROM device_mac WHERE device_id = 2`)
	ip := netip.MustParseAddr("192.168.1.20")
	for mac, want := range map[string][]netip.Addr{unknown: {ip}, own: nil} {
		f.visible = map[netip.Addr]string{ip: mac}
		identified(f, "devices/2/identify")
		if !slices.Equal(f.identifyIPs, want) {
			t.Errorf("without a MAC, %s there: asked at %v, want %v", mac, f.identifyIPs, want)
		}
	}
}

func TestIdentify_nothingFound(t *testing.T) {
	f := signedIn(t)
	f.household()
	b := parse[map[string]json.RawMessage](t, f.call("POST", "devices/2/identify", "", 200))
	for _, key := range []string{"asked", "claims", "services", "ports", "hints", "domains"} {
		if string(b[key]) != "[]" {
			t.Errorf("%s = %s, want []", key, b[key])
		}
	}
}

func TestAutoIdentify(t *testing.T) {
	f := signedIn(t)
	is := func(want bool) {
		t.Helper()
		if got := parse[autoIdentifyBody](t, f.call("GET", "identify", "", 200)); got.Enabled != want {
			t.Errorf("enabled = %v, want %v", got.Enabled, want)
		}
	}
	is(true)
	f.call("PUT", "identify", `{}`, 400)
	is(true)
	f.call("PUT", "identify", `{"enabled":false}`, 204)
	is(false)
}

func TestIdentify_refused(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.call("GET", "devices/9/identify", "", 404)
	f.call("POST", "devices/9/identify", "", 404)
	if f.identifyIPs != nil {
		t.Errorf("asked an unknown device at %v", f.identifyIPs)
	}
	f.identifyErr = identify.ErrRunning
	f.call("POST", "devices/1/identify", "", 409)
}

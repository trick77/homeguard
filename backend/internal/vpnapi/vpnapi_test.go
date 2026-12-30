package vpnapi

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/publicsuffix"

	"github.com/trick77/homeguard/internal/filter"
)

// Where the hosts are from, the app's own source where it is open:
//
//	proton      https://github.com/ProtonVPN/win-app
//	nordvpn     https://github.com/NordSecurity/nordvpn-linux
//	mullvad     https://github.com/mullvad/mullvadvpn-app
//	pia         https://github.com/pia-foss/desktop
//	surfshark   https://github.com/passteque/gluetun
//	windscribe  https://github.com/Windscribe/browser-extension
//	warp        https://github.com/ViRb3/wgcf
//
// Left out, as the service's own website calls them in a browser: api.ivpn.net on every page, api.windscribe.com on its
// status page.

func TestNames(t *testing.T) {
	stable := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	var ids, hosts []string
	for _, e := range parsed().entries {
		if !stable.MatchString(e.ID) || slices.Contains(ids, e.ID) {
			t.Errorf("id %q is malformed or there twice", e.ID)
		}
		ids = append(ids, e.ID)
		if strings.TrimSpace(e.Name) != e.Name {
			t.Errorf("%s: name %q", e.ID, e.Name)
		}
		if p, ok := ByID(e.ID); !ok || p != (Provider{ID: e.ID, Name: e.Name}) {
			t.Errorf("ByID(%q) = %+v, %v", e.ID, p, ok)
		}
		hosts = append(hosts, e.Hosts...)
	}
	for _, h := range hosts {
		if !filter.ValidName(h) || filter.Normalize(h) != h {
			t.Errorf("%q is no normalized hostname", h)
		}
		// A whole domain would take the website along.
		if domain, err := publicsuffix.EffectiveTLDPlusOne(h); err != nil || domain == h {
			t.Errorf("%s is a whole registrable domain or a public suffix: %v", h, err)
		}
		for _, other := range hosts {
			if strings.HasSuffix(h, "."+other) {
				t.Errorf("%s is below %s already", h, other)
			}
		}
	}
}

func TestFind(t *testing.T) {
	for name, want := range map[string]string{
		"vpn-api.proton.me":         "proton",
		"api.nordvpn.com":           "nordvpn",
		"a.b.api.nordvpn.com":       "nordvpn",
		"serverlist.piaservers.net": "pia",
		"api.cloudflareclient.com":  "warp",
		"nordvpn.com":               "",
		"www.nordvpn.com":           "",
		"myapi.nordvpn.com":         "",
		"proton.me":                 "",
		"mail.proton.me":            "",
		"dns.mullvad.net":           "",
		"api.ivpn.net":              "",
		"api.windscribe.com":        "",
		"api.nordvpn.com.example":   "",
		"":                          "",
	} {
		if p, ok := Find(name); p.ID != want || ok != (want != "") {
			t.Errorf("Find(%q) = %+v, %v, want %q", name, p, ok, want)
		}
	}
	if p, ok := ByID("unknown"); ok || p != (Provider{}) {
		t.Errorf("an unknown id = %+v, %v", p, ok)
	}
}

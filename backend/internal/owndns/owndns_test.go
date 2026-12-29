package owndns

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/publicsuffix"

	"github.com/trick77/homeguard/internal/filter"
)

// Where the operators document the hosts:
//
//	cloudflare             https://developers.cloudflare.com/1.1.1.1/infrastructure/network-operators/
//	google                 https://developers.google.com/speed/public-dns/docs/doh
//	                       https://developers.google.com/speed/public-dns/docs/dns-over-tls
//	quad9                  https://quad9.net/service/service-addresses-and-features/
//	opendns                https://umbrella.cisco.com/blog/enhancing-support-dns-encryption-with-dns-over-https
//	mullvad                https://mullvad.net/en/help/dns-over-https-and-dns-over-tls
//	dns-sb                 https://dns.sb/doh/ https://dns.sb/dot/
//	wikimedia              https://meta.wikimedia.org/wiki/Wikimedia_DNS
//	alidns                 https://alidns.com/
//	dnspod                 https://cloud.tencent.com/document/product/302/110784
//	iij                    https://policy.public.dns.iij.jp/
//	hurricane-electric     https://forums.he.net/index.php?topic=3996.0
//	digitale-gesellschaft  https://www.digitale-gesellschaft.ch/dns/
//	applied-privacy        https://applied-privacy.net/services/dns/
//	fdn                    https://www.fdn.fr/actions/dns/
//	private-relay          https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/

// dedicated are the registrable domains that serve nothing but the resolver. Any other one in the list is a mistake: it
// would take the operator's other sites along.
var dedicated = []string{
	"cloudflare-dns.com", "dns.google", "doh.sb", "dot.sb", "wikimedia-dns.org", "doh.pub", "dot.pub",
}

func TestNames(t *testing.T) {
	stable := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	var ids, hosts []string
	for _, e := range parsed().entries {
		if !stable.MatchString(e.ID) || slices.Contains(ids, e.ID) {
			t.Errorf("id %q is malformed or there twice", e.ID)
		}
		ids = append(ids, e.ID)
		if e.Name == "" || strings.TrimSpace(e.Name) != e.Name {
			t.Errorf("%s: name %q", e.ID, e.Name)
		}
		hosts = append(hosts, e.Hosts...)
	}
	for _, h := range hosts {
		if !filter.ValidName(h) || filter.Normalize(h) != h || !strings.Contains(h, ".") {
			t.Errorf("%q is no normalized hostname", h)
		}
		domain, err := publicsuffix.EffectiveTLDPlusOne(h)
		if err != nil {
			t.Errorf("%s is a public suffix: %v", h, err)
		}
		if domain == h && !slices.Contains(dedicated, h) {
			t.Errorf("%s is a whole registrable domain", h)
		}
		for _, other := range hosts {
			if strings.HasSuffix(h, "."+other) {
				t.Errorf("%s is below %s already", h, other)
			}
		}
	}
	for _, d := range dedicated {
		if !slices.Contains(hosts, d) {
			t.Errorf("%s is not in the list", d)
		}
	}
}

func TestFind(t *testing.T) {
	for name, want := range map[string]struct{ id, host string }{
		"cloudflare-dns.com":         {"cloudflare", "cloudflare-dns.com"},
		"mozilla.cloudflare-dns.com": {"cloudflare", "cloudflare-dns.com"},
		"one.one.one.one":            {"cloudflare", "one.one.one.one"},
		"dns.google":                 {"google", "dns.google"},
		"mask.icloud.com":            {PrivateRelay, "mask.icloud.com"},
		"a.b.mask-h2.icloud.com":     {PrivateRelay, "mask-h2.icloud.com"},
		"notcloudflare-dns.com":      {},
		"cloudflare.com":             {},
		"one.one":                    {},
		"google":                     {},
		"www.google.com":             {},
		"icloud.com":                 {},
		"quad9.net":                  {},
		"dns.google.example":         {},
		"":                           {},
	} {
		p, host, ok := Find(name)
		if p.ID != want.id || host != want.host || ok != (want.id != "") {
			t.Errorf("Find(%q) = %+v, %q, %v", name, p, host, ok)
		}
	}
}

func TestProviders(t *testing.T) {
	ps := Providers()
	for _, p := range ps {
		if got, ok := ByID(p.ID); !ok || got != p {
			t.Errorf("ByID(%q) = %+v, %v", p.ID, got, ok)
		}
	}
	if p, ok := ByID(PrivateRelay); !ok || p.Name != "iCloud Private Relay" || !slices.Contains(ps, p) {
		t.Errorf("Private Relay = %+v, %v", p, ok)
	}
	if p, ok := ByID("unknown"); ok || p != (Provider{}) {
		t.Errorf("an unknown id = %+v, %v", p, ok)
	}
}

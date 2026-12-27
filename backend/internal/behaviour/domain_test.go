package behaviour

import (
	"math"
	"testing"
)

func TestRegistrable(t *testing.T) {
	for name, want := range map[string]string{
		"example.com":              "example.com",
		"a.b.example.com":          "example.com",
		"_dmarc.example.com":       "example.com",
		"www.shop.co.uk":           "shop.co.uk",
		"shop.co.uk":               "shop.co.uk",
		"d1.cloudfront.net":        "d1.cloudfront.net",
		"x.d1.cloudfront.net":      "d1.cloudfront.net",
		"nas.unlisted-tld":         "nas.unlisted-tld",
		"notarpa.example":          "notarpa.example",
		"co.uk":                    "",
		"com":                      "",
		"localhost":                "",
		"":                         "",
		"arpa":                     "",
		"1.2.0.192.in-addr.arpa":   "",
		"home.arpa":                "",
		"_dns.resolver.arpa":       "",
		"192.0.2.1":                "",
		"2001:db8::1":              "",
		"::ffff:192.0.2.1":         "",
		"example.com.":             "",
		".example.com":             "",
		"a..example.com":           "",
		"xn--bcher-kva.example.ch": "example.ch",
	} {
		got, ok := Registrable(name)
		if got != want || ok != (want != "") {
			t.Errorf("Registrable(%q) = %q, %v, want %q", name, got, ok, want)
		}
	}
}

func TestUnder(t *testing.T) {
	domains := []string{"lan", "home.example", ""}
	for name, want := range map[string]bool{
		"lan":                true,
		"nas.lan":            true,
		"a.home.example":     true,
		"home.example":       true,
		"myhome.example":     false,
		"wlan":               false,
		"example":            false,
		"lan.example":        false,
		"home.example.other": false,
	} {
		if got := Under(name, domains); got != want {
			t.Errorf("Under(%q) = %v, want %v", name, got, want)
		}
	}
	if Under("nas.lan", nil) {
		t.Error("a name is under no domains")
	}
}

func TestEntropy(t *testing.T) {
	for s, want := range map[string]float64{
		"":                                 0,
		"aaaa":                             0,
		"ab":                               1,
		"aabb":                             1,
		"abcd":                             2,
		"0123456789abcdef":                 4,
		"abcdefghijklmnopqrstuvwxyz234567": 5,
		"üä":                               1,
	} {
		if got := Entropy(s); math.Abs(got-want) > 1e-9 {
			t.Errorf("Entropy(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestPrefix(t *testing.T) {
	for _, c := range []struct{ name, registrable, want string }{
		{"a.b.example.com", "example.com", "ab"},
		{"www.example.com", "example.com", "www"},
		{"example.com", "example.com", ""},
		{"notexample.com", "example.com", ""},
		{"www.other.com", "example.com", ""},
	} {
		if got := Prefix(c.name, c.registrable); got != c.want {
			t.Errorf("Prefix(%q, %q) = %q, want %q", c.name, c.registrable, got, c.want)
		}
	}
}

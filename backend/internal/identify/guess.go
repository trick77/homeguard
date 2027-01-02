package identify

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/trick77/homeguard/internal/store"
)

// Sources of a guess that are no claim's.
const (
	SourceDHCP  = "dhcp"
	SourceName  = "name"   // what the router or the device calls it
	SourcePorts = "ports"  // what it offers
	SourceHints = "lookup" // a name it asked for
	SourceModel = "model"  // the language model
)

// maxLabelRunes of a guess: it stands where a name does.
const maxLabelRunes = 50

// Evidence is all that is known about what a device is.
type Evidence struct {
	Answered bool     `json:"answered"` // to anything
	Claims   []Claim  `json:"claims"`   // what it says it is
	Services []string `json:"services"` // Bonjour's
	Ports    []Port   `json:"ports"`
	MAC      string   `json:"mac"`   // what it says, "" for unknown
	Hints    []Hint   `json:"hints"` // from the query log
	Domains  []string `json:"domains"`
	DHCP     *DHCP    `json:"dhcp"` // nil: not heard
	Name     string   `json:"name"` // looked up, "" for none
}

// rulesFile is kept by hand: what the texts of devices say about them. The first rule that fits counts. It matches
// anywhere, whatever the case. Without a label the device's own words stand, where they are a model.
//
//go:embed rules.json
var rulesFile []byte

type rule struct {
	Match string `json:"match"`
	Label string `json:"label"`
	Kind  string `json:"kind"`

	pattern *regexp.Regexp
}

var rules = sync.OnceValue(func() []rule {
	var rs []rule
	if err := json.Unmarshal(rulesFile, &rs); err != nil {
		panic("rules.json: " + err.Error())
	}
	for i := range rs {
		rs[i].pattern = regexp.MustCompile("(?i)" + rs[i].Match)
	}
	return rs
})

func ruleFor(text string) (rule, bool) {
	rs := rules()
	i := slices.IndexFunc(rs, func(r rule) bool { return r.pattern.MatchString(text) })
	if i < 0 {
		return rule{}, false
	}
	return rs[i], true
}

// namesModel are the sources whose Model is that of the device, the most trustworthy first. The model of any other is a
// piece of software.
var namesModel = []string{
	SourcePage, SourceTPLink, SourceIPP, SourceUPnP, SourceBonjour, SourceWSD,
}

// softwareOnly are the others, by what they tell about a device.
var softwareOnly = []string{SourceSNMP, SourceSMB, SourceCert, SourceWeb, SourceRTSP, SourceBanner, SourceNetBIOS}

// MakeGuess is what e says together, without the language model. The same evidence gives the same guess.
func MakeGuess(e Evidence) Guess {
	e.Claims = e.ownClaims()
	g := e.fromClaims(namesModel, true)
	// A model nobody knows the kind of leaves that to the others, but its words stand.
	for _, next := range []func() Guess{
		func() Guess { return e.fromClaims(softwareOnly, false) }, e.fromDHCP, e.fromName, e.fromOffers, e.fromHints,
	} {
		if g.Kind != "" && g.Label != "" {
			break
		}
		n := next()
		switch {
		case g == Guess{}:
			g = n
		case g.Kind == "":
			g.Kind = n.Kind
		case g.Kind == n.Kind:
			g.Label = n.Label
		}
	}
	return g
}

// claimRule goes by what c is, and only without a rule for that by its name: a plug is called after what hangs on it.
func claimRule(c Claim) (r rule, byName, ok bool) {
	if r, ok = ruleFor(c.Maker + " " + c.Model); ok {
		return r, false, true
	}
	r, ok = ruleFor(c.Name)
	return r, true, ok
}

func kindOf(c Claim) string {
	r, _, _ := claimRule(c)
	return r.Kind
}

// ownClaims are the claims without those of a printer that a computer shares: it answers for it. A printer shares files
// too, but takes print jobs on port 9100, which a computer does not.
func (e Evidence) ownClaims() []Claim {
	open := func(ports ...uint16) bool {
		return slices.ContainsFunc(e.Ports, func(p Port) bool { return slices.Contains(ports, p.Port) })
	}
	computer := open(445, 548) && !open(9100) ||
		slices.ContainsFunc(e.Claims, func(c Claim) bool { return kindOf(c) == store.DeviceKindComputer })
	if !computer {
		return e.Claims
	}
	return slices.DeleteFunc(slices.Clone(e.Claims), func(c Claim) bool {
		return c.Source == SourceIPP || c.Source == SourceBonjour && kindOf(c) == store.DeviceKindPrinter
	})
}

func (e Evidence) fromClaims(sources []string, models bool) Guess {
	var unknown Guess // a model without a rule
	for _, source := range sources {
		for _, c := range e.Claims {
			if c.Source != source {
				continue
			}
			words := ""
			if models {
				words = modelLabel(c)
			}
			if r, byName, ok := claimRule(c); ok {
				if r.Label != "" && (!byName || words == "") {
					words = r.Label
				}
				return Guess{Label: words, Kind: r.Kind, Source: source}
			}
			if words != "" && unknown == (Guess{}) {
				unknown = Guess{Label: words, Source: source}
			}
		}
	}
	return unknown
}

// modelLabel is a claim's maker and model in one, "" without a model that reads like one.
func modelLabel(c Claim) string {
	model := c.Model
	if model == "" || strings.Contains(model, ":") { // WS-Discovery's types, "wsdp:Device"
		return ""
	}
	if c.Maker != "" && !strings.Contains(strings.ToLower(model), strings.ToLower(c.Maker)) {
		model = c.Maker + " " + model
	}
	return shorten(model)
}

func shorten(s string) string {
	if utf8.RuneCountInString(s) <= maxLabelRunes {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:maxLabelRunes-1])) + "…"
}

// windowsParams and appleParams are options only these systems ask for together.
var (
	windowsParams = []string{"43", "44", "46", "47", "249"}
	applePrefix   = "1,121,3,6,15,"
)

func (e Evidence) fromDHCP() Guess {
	if e.DHCP == nil {
		return Guess{}
	}
	if r, ok := ruleFor(e.DHCP.Hostname + " " + e.DHCP.VendorClass); ok {
		return Guess{Label: r.Label, Kind: r.Kind, Source: SourceDHCP}
	}
	params := strings.Split(e.DHCP.Params, ",")
	missing := slices.ContainsFunc(windowsParams, func(p string) bool { return !slices.Contains(params, p) })
	switch class := strings.ToLower(e.DHCP.VendorClass); {
	case strings.HasPrefix(class, "msft") || !missing:
		// An Xbox says so too, but has a name that tells.
		return Guess{Label: "Windows computer", Kind: store.DeviceKindComputer, Source: SourceDHCP}
	case strings.HasPrefix(class, "android"):
		return Guess{Label: "Android device", Source: SourceDHCP}
	case strings.HasPrefix(e.DHCP.Params+",", applePrefix) && slices.Contains(params, "252"):
		return Guess{Label: "Apple device", Source: SourceDHCP}
	}
	return Guess{}
}

func (e Evidence) fromName() Guess {
	host, _, _ := strings.Cut(e.Name, ".")
	if r, ok := ruleFor(host); ok {
		return Guess{Label: r.Label, Kind: r.Kind, Source: SourceName}
	}
	return Guess{}
}

// offers are what only one kind of device has, by Bonjour service or by port.
var offers = []struct {
	service string
	port    uint16
	kind    string
}{
	{"_pdl-datastream._tcp", 9100, store.DeviceKindPrinter},
	{"_ipp._tcp", 515, store.DeviceKindPrinter},
	{"_scanner._tcp", 0, store.DeviceKindPrinter},
	{"_androidtvremote2._tcp", 6466, store.DeviceKindTV},
	{"_sonos._tcp", 1400, store.DeviceKindSpeaker},
	{"_hue._tcp", 0, store.DeviceKindAppliance},
	{"_esphomelib._tcp", 6053, store.DeviceKindAppliance},
	{"", 6668, store.DeviceKindAppliance},
	{"", 9295, store.DeviceKindConsole},
	{"", 8060, store.DeviceKindTV},
	{"", 7676, store.DeviceKindTV},
	{"", 34567, store.DeviceKindCamera},
	{"", 37777, store.DeviceKindCamera},
	{"", 554, store.DeviceKindCamera},
	{"", 3389, store.DeviceKindComputer},
}

func (e Evidence) fromOffers() Guess {
	// A computer shares its printer and answers for it: what it shares files with says what it is.
	shares := slices.ContainsFunc(e.Ports, func(p Port) bool { return p.Port == 445 || p.Port == 548 })
	for _, o := range offers {
		if o.kind == store.DeviceKindPrinter && shares {
			continue
		}
		if o.service != "" && slices.Contains(e.Services, o.service) ||
			o.port != 0 && slices.ContainsFunc(e.Ports, func(p Port) bool { return p.Port == o.port }) {
			return Guess{Kind: o.kind, Source: SourcePorts}
		}
	}
	return Guess{}
}

// hintKinds are those of the hints that tell one.
var hintKinds = map[string]string{"Mac": store.DeviceKindComputer, "Nintendo": store.DeviceKindConsole}

// fromHints goes by the hints that tell most: an iPhone asks for what every Apple device does, too.
func (e Evidence) fromHints() Guess {
	var said []string
	for _, h := range e.Hints {
		if !slices.Contains(said, h.Hint) {
			said = append(said, h.Hint)
		}
	}
	for general, special := range map[string][]string{
		"Apple": {"iPhone or iPad", "Mac"}, "Android": {"Huawei", "Xiaomi", "Amazon device"},
		"Android or ChromeOS": {"Android", "Huawei", "Xiaomi", "Amazon device"},
	} {
		if slices.ContainsFunc(special, func(s string) bool { return slices.Contains(said, s) }) {
			said = slices.DeleteFunc(said, func(s string) bool { return s == general })
		}
	}
	// Two platforms: a computer with guests on it, or a router that hides others behind its address.
	if len(said) != 1 {
		return Guess{}
	}
	label := said[0]
	if label == "Apple" || label == "Android" || label == "Huawei" || label == "Xiaomi" || label == "Nintendo" {
		label += " device"
	}
	return Guess{Label: label, Kind: hintKinds[said[0]], Source: SourceHints}
}

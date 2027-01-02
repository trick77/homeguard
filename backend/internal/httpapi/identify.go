package httpapi

import (
	"net/http"
	"time"

	"github.com/trick77/homeguard/internal/identify"
	"github.com/trick77/homeguard/internal/oui"
)

// identifyBody is what is known about what a device is.
type identifyBody struct {
	identify.Evidence
	// Asked are the addresses it was asked at, none: it is in no network homeguard is in. Null in what is stored.
	Asked   []string   `json:"asked"`
	Vendor  string     `json:"vendor"`  // of the MAC it says it has, "" for unknown
	AskedAt *time.Time `json:"askedAt"` // null: never
	Guess   *guessBody `json:"guess"`   // null: none
}

// guessBody is what a device probably is. It is shown and nothing else: most of it is the device's own word.
type guessBody struct {
	Label  string `json:"label"`  // "" when only the kind is known
	Kind   string `json:"kind"`   // "" for unknown
	Source string `json:"source"` // what it goes by: a claim's source, dhcp, name, ports, lookup or model
}

func newGuess(g identify.Guess) *guessBody {
	if g.Label == "" && g.Kind == "" {
		return nil
	}
	return &guessBody{Label: g.Label, Kind: g.Kind, Source: g.Source}
}

func newIdentifyBody(f identify.Found) identifyBody {
	b := identifyBody{Evidence: f.Evidence, AskedAt: optional(f.AskedAt), Guess: newGuess(f.Guess)}
	b.Vendor, _ = oui.Vendor(f.Evidence.MAC)
	return b
}

// identified answers what was found about a device earlier.
func (a api) identified(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	found, err := a.Identify.Found(r.Context(), id)
	if err != nil {
		return err
	}
	return ok(w, newIdentifyBody(found))
}

// identifyDevice asks the device now.
func (a api) identifyDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	look, err := a.Identify.Identify(r.Context(), id)
	if err != nil {
		return err
	}
	b := newIdentifyBody(look.Found)
	b.Asked = []string{}
	for _, ip := range look.Asked {
		b.Asked = append(b.Asked, ip.String())
	}
	return ok(w, b)
}

type autoIdentifyBody struct {
	Enabled bool `json:"enabled"`
}

// autoIdentify answers whether devices are identified without a click.
func (a api) autoIdentify(w http.ResponseWriter, r *http.Request) error {
	on, err := a.Identify.Enabled(r.Context())
	if err != nil {
		return err
	}
	return ok(w, autoIdentifyBody{on})
}

func (a api) setAutoIdentify(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[enabledBody](w, r)
	if err != nil {
		return err
	}
	if b.Enabled == nil {
		return badRequest("enabled is missing")
	}
	return done(w, a.Identify.SetEnabled(r.Context(), *b.Enabled))
}

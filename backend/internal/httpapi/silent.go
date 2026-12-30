package httpapi

import (
	"fmt"
	"net/http"
	"time"

	"github.com/trick77/homeguard/internal/oui"
	"github.com/trick77/homeguard/internal/silent"
)

type silentBody struct {
	Devices []silentDevice `json:"devices"`
}

// silentDevice is somebody online who does not ask.
type silentDevice struct {
	MAC       string     `json:"mac"`
	Address   string     `json:"address"`
	Name      string     `json:"name"`      // "" for none
	Vendor    string     `json:"vendor"`    // "" for unknown
	RandomMAC bool       `json:"randomMac"` // so it has no vendor
	AskedAt   *time.Time `json:"askedAt"`   // null for never
	LastSeen  time.Time  `json:"lastSeen"`
	Expected  bool       `json:"expected"` // the owner says that it need not ask
}

func (a api) silentDevices(w http.ResponseWriter, r *http.Request) error {
	ds, err := a.Silent.List(r.Context())
	if err != nil {
		return err
	}
	b := silentBody{Devices: make([]silentDevice, 0, len(ds))} // never null
	for _, d := range ds {
		s := silentDevice{
			MAC: d.MAC, Address: d.IP, Name: d.Name, RandomMAC: oui.Random(d.MAC), AskedAt: optional(d.AskedAt),
			LastSeen: d.LastSeen.UTC(), Expected: d.Expected,
		}
		s.Vendor, _ = oui.Vendor(d.MAC)
		b.Devices = append(b.Devices, s)
	}
	return ok(w, b)
}

func (a api) expectSilent(w http.ResponseWriter, r *http.Request) error {
	return done(w, a.Silent.SetExpected(r.Context(), r.PathValue("mac"), true))
}

func (a api) unexpectSilent(w http.ResponseWriter, r *http.Request) error {
	return done(w, a.Silent.SetExpected(r.Context(), r.PathValue("mac"), false))
}

// silentCheck tells of those online who do not ask, unless the owner expects it. false for none: that all ask would be
// too much to say, only a gateway sees everybody.
func silentCheck(ds []silent.Device) (checkBody, bool) {
	n := 0
	for _, d := range ds {
		if !d.Expected {
			n++
		}
	}
	if n == 0 {
		return checkBody{}, false
	}
	return checkBody{ID: "silent", State: "warn", Text: fmt.Sprintf("Devices: %d online but not asking", n)}, true
}

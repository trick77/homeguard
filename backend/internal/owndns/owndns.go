// Package owndns knows the names of public encrypted resolvers and of iCloud Private Relay: a device that looks one up
// may ask its questions there, past this server.
//
// Only hostnames the operator documents, never a domain that serves other things too, and no filtering services. The
// source of each is in the test.
package owndns

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed names.json
var namesFile []byte

// PrivateRelay is the id of iCloud Private Relay, the one entry that is no resolver.
const PrivateRelay = "private-relay"

// Provider is who runs a resolver or relay. The ID is stored with signals: it never changes.
type Provider struct {
	ID, Name string
}

type entry struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"` // normalized, each with everything below it
}

type data struct {
	entries []entry
	byHost  map[string]Provider
	byID    map[string]Provider
}

var parsed = sync.OnceValue(func() data {
	d := data{byHost: map[string]Provider{}, byID: map[string]Provider{}}
	if err := json.Unmarshal(namesFile, &d.entries); err != nil {
		panic("names.json: " + err.Error())
	}
	for _, e := range d.entries {
		p := Provider{ID: e.ID, Name: e.Name}
		if _, twice := d.byID[e.ID]; twice || e.ID == "" || e.Name == "" || len(e.Hosts) == 0 {
			panic("names.json: bad entry " + e.ID)
		}
		d.byID[e.ID] = p
		for _, h := range e.Hosts {
			if _, twice := d.byHost[h]; twice || h == "" {
				panic("names.json: bad host " + h + " of " + e.ID)
			}
			d.byHost[h] = p
		}
	}
	return d
})

// Find returns whose encrypted DNS a normalized name belongs to, and the host of the list that covers it.
func Find(name string) (p Provider, host string, ok bool) {
	byHost := parsed().byHost
	for host, more := name, true; more; _, host, more = strings.Cut(host, ".") {
		if p, ok := byHost[host]; ok {
			return p, host, true
		}
	}
	return Provider{}, "", false
}

// ByID returns the provider with this id.
func ByID(id string) (Provider, bool) {
	p, ok := parsed().byID[id]
	return p, ok
}

// Providers returns all of them in the order of the file; the slice is the caller's.
func Providers() []Provider {
	d := parsed()
	out := make([]Provider, 0, len(d.entries))
	for _, e := range d.entries {
		out = append(out, d.byID[e.ID])
	}
	return out
}

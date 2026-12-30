// Package services knows the domains of the services a policy can block, such as TikTok or Netflix, and the times it
// lets them through.
//
// The list is kept by hand and ships in the binary. It has only domains that belong to the service: never the shared
// ones of a CDN, which would take other sites along.
package services

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed services.json
var servicesFile []byte

// Service is one that can be blocked. The ID is stored with policies: it never changes.
type Service struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Group string `json:"group"`
}

// Choice is what a policy blocks, always but for its free times.
type Choice struct {
	Blocked []string // ids
	Free    Schedule
}

type entry struct {
	Service
	Hosts []string `json:"hosts"` // normalized, each with everything below it
	Exact []string `json:"exact"` // normalized, the name alone
}

type data struct {
	entries []entry
	byID    map[string]entry
	byName  map[string]Service // of Hosts and Exact
}

var parsed = sync.OnceValue(func() data {
	d := data{byID: map[string]entry{}, byName: map[string]Service{}}
	if err := json.Unmarshal(servicesFile, &d.entries); err != nil {
		panic("services.json: " + err.Error())
	}
	for _, e := range d.entries {
		if _, twice := d.byID[e.ID]; twice || e.ID == "" || e.Name == "" || e.Group == "" || len(e.Hosts) == 0 {
			panic("services.json: bad entry " + e.ID)
		}
		d.byID[e.ID] = e
		for _, names := range [][]string{e.Hosts, e.Exact} {
			for _, n := range names {
				if _, twice := d.byName[n]; twice || n == "" {
					panic("services.json: bad name " + n + " of " + e.ID)
				}
				d.byName[n] = e.Service
			}
		}
	}
	return d
})

// All returns every service, in groups and by name within one; the slice is the caller's.
func All() []Service {
	d := parsed()
	out := make([]Service, 0, len(d.entries))
	for _, e := range d.entries {
		out = append(out, e.Service)
	}
	return out
}

// Known reports whether there is a service with this id.
func Known(id string) bool {
	_, ok := parsed().byID[id]
	return ok
}

// ByDomain returns the service a domain of the list belongs to, as Names.Find returns it.
func ByDomain(domain string) (Service, bool) {
	s, ok := parsed().byName[domain]
	return s, ok
}

// Names are the domains of some services. The zero value has none. It is never changed: safe for concurrent use.
type Names struct{ hosts, exact map[string]bool }

// NamesOf returns the domains of the services with these ids; one that is not known has none.
func NamesOf(ids []string) Names {
	d := parsed()
	n := Names{hosts: map[string]bool{}, exact: map[string]bool{}}
	for _, id := range ids {
		for _, h := range d.byID[id].Hosts {
			n.hosts[h] = true
		}
		for _, h := range d.byID[id].Exact {
			n.exact[h] = true
		}
	}
	return n
}

// Find returns the domain that covers a normalized name, the closest one, "" for none.
func (n Names) Find(name string) string {
	if len(n.hosts) == 0 {
		return ""
	}
	if n.exact[name] {
		return name
	}
	for host, more := name, true; more; _, host, more = strings.Cut(host, ".") {
		if n.hosts[host] {
			return host
		}
	}
	return ""
}

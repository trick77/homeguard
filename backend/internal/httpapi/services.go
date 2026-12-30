package httpapi

import (
	"net/http"
	"time"

	"github.com/trick77/homeguard/internal/services"
	"github.com/trick77/homeguard/internal/store"
)

type servicesBody struct {
	Services []services.Service `json:"services"` // in groups, by name within one
	// Now is the time by the server's clock, which the free times count by, as 2006-01-02T15:04:05+01:00.
	Now string `json:"now"`
}

func (a api) services(w http.ResponseWriter, _ *http.Request) error {
	return ok(w, servicesBody{Services: services.All(), Now: a.Now().Format(time.RFC3339)})
}

type serviceLookup struct {
	Name      string     `json:"name"`
	Domain    string     `json:"domain"`    // of the service, which covers the name
	FreeUntil *time.Time `json:"freeUntil"` // null: blocked now
}

// lookupService is the service of a normalized name if a policy blocks it, nil for none and when the owner allows the
// name.
func (a api) lookupService(policy int64, name string) *serviceLookup {
	domain, until := a.Proxy.LookupService(policy, name)
	if v := a.Filter.Match(policy, name); domain == "" || v.Allowed && v.Source == "allow" {
		return nil
	}
	return &serviceLookup{Name: serviceName(domain), Domain: domain, FreeUntil: optional(until)}
}

// serviceName is the name of the service a domain of the list belongs to, "" when this version does not have it.
func serviceName(domain string) string {
	s, _ := services.ByDomain(domain)
	return s.Name
}

// blockedService is the service a logged query was refused for, "" for none.
func blockedService(note, rule string) string {
	if note != store.NoteService {
		return ""
	}
	return serviceName(rule)
}

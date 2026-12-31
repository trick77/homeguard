package httpapi

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/dnsproxy"
)

func TestDNSRoutes(t *testing.T) {
	f := signedIn(t)
	list := parse[listBody](t, f.call("POST", "lists",
		`{"content":"||adult.example^","class":"nuisance","name":"Adult","unused":true}`, 201))
	if list.Enabled || len(list.Routes) != 0 {
		t.Errorf("list = %+v, want it unused", list)
	}
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	added := parse[dnsRouteBody](t, f.call("POST", "dns-routes", fmt.Sprintf(`{"name":"Sensitive","lists":[%d],
		"upstreams":[{"address":"https://192.0.2.9/s3cret/dns-query"},{"address":"tls://192.0.2.2"}]}`, list.ID), 201))
	if added.Name != "Sensitive" || len(added.Lists) != 1 || !added.Lists[0].Loaded || added.NoEffect ||
		len(added.Lists[0].BlockedIn) != 0 || added.Domains == nil || added.FailedSince != nil {
		t.Errorf("added %+v", added)
	}
	// The second one's address is also a usual upstream's, in clear text on another port.
	want := []routeUpstreamEntry{
		{ID: added.Upstreams[0].ID, Address: "https://192.0.2.9"},
		{ID: added.Upstreams[1].ID, Address: "tls://192.0.2.2:853", Usual: true},
	}
	if !slices.Equal(added.Upstreams, want) {
		t.Errorf("upstreams = %+v, want %+v", added.Upstreams, want)
	}

	for _, l := range get[listsBody](f, "lists").Lists {
		if l.ID == list.ID && !slices.Equal(l.Routes, []string{"Sensitive"}) {
			t.Errorf("routes of the list = %q", l.Routes)
		}
	}

	route := func() dnsRouteBody { t.Helper(); return get[dnsRoutesBody](f, "dns-routes").Routes[0] }
	f.call("PUT", fmt.Sprintf("policies/2/lists/%d", list.ID), `{"enabled":true}`, 204)
	if r := route(); !slices.Equal(r.Lists[0].BlockedIn, []string{"Kids"}) || r.NoEffect {
		t.Errorf("blocked for Kids: %+v", r)
	}
	f.call("PUT", fmt.Sprintf("policies/1/lists/%d", list.ID), `{"enabled":true}`, 204)
	if r := route(); len(r.Lists[0].BlockedIn) != 2 || !r.NoEffect {
		t.Errorf("blocked everywhere: %+v", r)
	}
	if b := get[lookupBody](f, "lookup?domain=www.adult.example"); !b.Blocked || b.Route != "Sensitive" {
		t.Errorf("lookup = %+v, want it blocked and the route it would take", b)
	}
	if b := get[lookupBody](f, "lookup?domain=plain.example"); b.Route != "" {
		t.Errorf("lookup = %+v, want no route", b)
	}

	f.call("DELETE", fmt.Sprintf("lists/%d", list.ID), "", 400)
	f.call("POST", "dns-routes", `{"name":"Sensitive","domains":["a.example"],"upstreams":[{"address":"tls://192.0.2.8"}]}`, 409)
	f.call("POST", "dns-routes", `{"name":"Clear","domains":["a.example"],"upstreams":[{"address":"192.0.2.8"}]}`, 400)
	f.call("PUT", "dns-routes/99", `{"name":"X","domains":["a.example"],"upstreams":[{"address":"tls://192.0.2.8"}]}`, 404)
	f.probeErr = dnsproxy.CheckError("The upstream did not answer.")
	f.call("POST", "dns-routes", `{"name":"Dead","domains":["a.example"],"upstreams":[{"address":"tls://192.0.2.8"}]}`, 400)
	// One it has is not asked again.
	f.call("PUT", fmt.Sprintf("dns-routes/%d", added.ID),
		fmt.Sprintf(`{"name":"Sensitive","domains":["a.example"],"upstreams":[{"id":%d}]}`, added.Upstreams[0].ID), 204)
	if r := route(); len(r.Upstreams) != 1 || r.Upstreams[0] != want[0] || r.NoEffect {
		t.Errorf("changed to %+v", r)
	}
	f.call("DELETE", fmt.Sprintf("dns-routes/%d", added.ID), "", 204)
	f.call("DELETE", fmt.Sprintf("dns-routes/%d", added.ID), "", 404)
	if strings.Contains(f.bodies.String(), "s3cret") || strings.Contains(f.log.String(), "s3cret") {
		t.Error("the key got out")
	}
}

func TestQueries_route(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.call("POST", "dns-routes", `{"name":"R","domains":["a.example"],"upstreams":[{"address":"tls://192.0.2.9"}]}`, 201)
	f.query(0, 1, "a.example", "allowed", "", nil)
	f.exec(`UPDATE query SET route_id = 1 WHERE name = 'a.example'`)
	named := func() string {
		t.Helper()
		for _, q := range get[queriesBody](f, "queries").Queries {
			if q.Name == "a.example" {
				return q.Route
			}
		}
		t.Fatal("the query is missing")
		return ""
	}
	if got := named(); got != "R" {
		t.Errorf("route = %q", got)
	}
	f.call("DELETE", "dns-routes/1", "", 204)
	if got := named(); got != "" {
		t.Errorf("route = %q after it was removed", got)
	}
}

func TestHostOf(t *testing.T) {
	for shown, want := range map[string]string{
		"192.0.2.1:53": "192.0.2.1", "tls://192.0.2.1:853": "192.0.2.1", "https://192.0.2.1": "192.0.2.1",
		"tls://[2001:db8::1]:853": "2001:db8::1", "https://[2001:db8::1]": "2001:db8::1",
	} {
		if got := hostOf(shown); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", shown, got, want)
		}
	}
}

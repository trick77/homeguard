package lists

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/catalog"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
)

const secretResolver = "https://192.0.2.7/k3y/dns-query"

// routing is a started fixture that notes the routes handed on and the resolvers probed.
type routing struct {
	*fixture
	handed   []Route
	probed   []string
	probeErr error
}

func newRouting(t *testing.T, entries ...catalog.Entry) *routing {
	t.Helper()
	r := &routing{fixture: newFixture(t, entries...)}
	r.opt.OnRoutes = func(rs []Route) { r.handed = rs }
	r.opt.Probe = func(_ context.Context, u dnsproxy.Upstream) error {
		r.probed = append(r.probed, u.Address())
		return r.probeErr
	}
	r.start()
	return r
}

func (r *routing) add(n NewRoute) Route {
	r.t.Helper()
	route, err := r.AddRoute(r.t.Context(), n)
	r.ok(err)
	return route
}

func at(addresses ...string) []NewRouteUpstream {
	var out []NewRouteUpstream
	for _, a := range addresses {
		out = append(out, NewRouteUpstream{Address: a})
	}
	return out
}

func (r *routing) names() []string {
	r.t.Helper()
	rs, err := r.Routes(r.t.Context())
	r.ok(err)
	var out []string
	for _, x := range rs {
		out = append(out, x.Name)
	}
	return out
}

func TestRoutes(t *testing.T) {
	r := newRouting(t, ads)
	id := r.idOf(ads.URL)
	first := r.add(NewRoute{
		Name: " Sensitive ", Domains: []string{"B.example.", "a.example", "a.example"}, Lists: []int64{id, id},
		Upstreams: at(secretResolver, "tls://192.0.2.8"),
	})
	if first.Name != "Sensitive" || !slices.Equal(first.Domains, []string{"a.example", "b.example"}) ||
		!slices.Equal(first.Lists, []int64{id}) || len(first.Upstreams) != 2 || first.Upstreams[0].Address() != secretResolver {
		t.Errorf("stored %+v", first)
	}
	if len(r.handed) != 1 || r.handed[0].ID != first.ID {
		t.Errorf("handed on %+v", r.handed)
	}
	second := r.add(NewRoute{Name: "Other", Domains: []string{"c.example"}, Upstreams: at("tls://192.0.2.9")})
	r.ok(r.OrderRoutes(t.Context(), []int64{second.ID, first.ID}))
	if got := r.names(); !slices.Equal(got, []string{"Other", "Sensitive"}) {
		t.Errorf("order = %q", got)
	}

	// One it has is named by its id and not probed again; the order is the new one.
	r.probed = nil
	changed, err := r.ChangeRoute(t.Context(), first.ID, NewRoute{
		Name: "Sensitive", Domains: []string{"a.example"},
		Upstreams: []NewRouteUpstream{{Address: "tls://192.0.2.10"}, {ID: first.Upstreams[0].ID}},
	})
	r.ok(err)
	if !slices.Equal(r.probed, []string{"tls://192.0.2.10:853"}) {
		t.Errorf("probed %q, want the new one only", r.probed)
	}
	if len(changed.Upstreams) != 2 || changed.Upstreams[1].Address() != secretResolver ||
		changed.Upstreams[1].ID != first.Upstreams[0].ID || len(changed.Lists) != 0 {
		t.Errorf("changed to %+v", changed)
	}

	r.ok(r.RemoveRoute(t.Context(), first.ID))
	if err := r.RemoveRoute(t.Context(), first.ID); !errors.Is(err, ErrRouteNotFound) {
		t.Errorf("removed twice: %v", err)
	}
	if third := r.add(NewRoute{Name: "Third", Domains: []string{"d.example"}, Upstreams: at("tls://192.0.2.9")}); third.ID <= second.ID {
		t.Errorf("id %d is not a new one", third.ID)
	}
}

func TestChangeRoute_newResolverFirst(t *testing.T) {
	r := newRouting(t)
	route := r.add(NewRoute{Name: "R", Domains: []string{"a.example"}, Upstreams: at("tls://192.0.2.1")})
	first := route.Upstreams[0].ID
	change := func(us ...NewRouteUpstream) (Route, error) {
		return r.ChangeRoute(t.Context(), route.ID, NewRoute{Name: "R", Domains: []string{"a.example"}, Upstreams: us})
	}
	changed, err := change(NewRouteUpstream{Address: "tls://192.0.2.2"}, NewRouteUpstream{ID: first})
	r.ok(err)
	if us := changed.Upstreams; len(us) != 2 || us[1].ID != first || us[0].ID == first {
		t.Errorf("upstreams = %+v, want the new one, then the one it had", us)
	}
	// A form still open with the first one must not get the one that came in its place.
	if _, err := change(at("tls://192.0.2.3")...); err != nil {
		t.Fatal(err)
	}
	if got, err := change(NewRouteUpstream{ID: first}); !errors.Is(err, ErrInvalid) {
		t.Errorf("an outdated id stored %+v, %v", got, err)
	}
}

// A routed list that is off and becomes a threat list in the catalogue must not start to block for everybody.
func TestStart_routedListOfAnotherClass(t *testing.T) {
	r := newRouting(t)
	r.storeCopy(threat.URL, "||listed.example^")
	l, err := r.Add(t.Context(), NewList{URL: threat.URL, Class: filter.Nuisance, Unused: true})
	r.ok(err)
	r.add(NewRoute{Name: "R", Lists: []int64{l.ID}, Upstreams: at("tls://192.0.2.9")})
	if !r.opt.Filter.ListedIn([]int64{l.ID}, "listed.example") {
		t.Fatal("the list is not loaded, this proves nothing")
	}
	r.catalogue(threat)
	r.start()
	if r.match("listed.example").Blocked {
		t.Error("blocked by a list that is off")
	}
	if rs, err := r.Routes(t.Context()); err != nil || !slices.Equal(rs[0].Lists, []int64{l.ID}) {
		t.Errorf("routes = %+v, %v, want the list still shown there", rs, err)
	}
	r.restore(r.backup())
}

// A list this version does not know was all the route is for: it stays, and a backup of that can be restored again.
func TestRestore_routeWithoutItsList(t *testing.T) {
	r := newRouting(t)
	b := Backup{
		Catalogue: []CatalogueBackup{{ID: "from-the-future", Enabled: new(false)}}, Own: []OwnBackup{},
		Allow: []string{}, Block: []string{}, Policies: []PolicyBackup{home()},
		Routes: []RouteBackup{{
			Name: "R", Domains: []string{}, Lists: []ListRef{{CatalogID: "from-the-future"}},
			Upstreams: []string{secretResolver},
		}},
	}
	for range 2 {
		if r.restore(b); !slices.Equal(r.names(), []string{"R"}) {
			t.Errorf("routes = %q", r.names())
		}
		b = r.backup()
	}
}

func TestAddRoute_refused(t *testing.T) {
	r := newRouting(t, ads, threat)
	r.add(NewRoute{Name: "Taken", Domains: []string{"a.example"}, Upstreams: at("tls://192.0.2.9")})
	good := func() NewRoute {
		return NewRoute{Name: "New", Domains: []string{"a.example"}, Upstreams: at(secretResolver)}
	}
	for what, tc := range map[string]struct {
		change func(*NewRoute)
		want   error
	}{
		"no name":           {func(n *NewRoute) { n.Name = " " }, ErrInvalid},
		"name taken":        {func(n *NewRoute) { n.Name = "Taken" }, ErrRouteExists},
		"nothing to route":  {func(n *NewRoute) { n.Domains = nil }, ErrInvalid},
		"no domain":         {func(n *NewRoute) { n.Domains = []string{"a b"} }, ErrInvalid},
		"no resolver":       {func(n *NewRoute) { n.Upstreams = nil }, ErrInvalid},
		"clear text":        {func(n *NewRoute) { n.Upstreams = at("192.0.2.1") }, ErrInvalid},
		"one twice":         {func(n *NewRoute) { n.Upstreams = at(secretResolver, secretResolver) }, ErrInvalid},
		"a stranger's":      {func(n *NewRoute) { n.Upstreams = []NewRouteUpstream{{ID: 1}} }, ErrInvalid},
		"too many":          {func(n *NewRoute) { n.Upstreams = make([]NewRouteUpstream, maxRouteUpstreams+1) }, ErrInvalid},
		"a threat list":     {func(n *NewRoute) { n.Lists = []int64{r.idOf(threat.URL)} }, ErrInvalid},
		"a list that isn't": {func(n *NewRoute) { n.Lists = []int64{99} }, ErrInvalid},
	} {
		n := good()
		tc.change(&n)
		if _, err := r.AddRoute(t.Context(), n); !errors.Is(err, tc.want) || strings.Contains(err.Error(), "k3y") {
			t.Errorf("%s: %v, want %v and no key", what, err, tc.want)
		}
	}
	r.probeErr = dnsproxy.CheckError("No.")
	if _, err := r.AddRoute(t.Context(), good()); !errors.Is(err, r.probeErr) {
		t.Errorf("a dead resolver: %v", err)
	}
	if got := r.names(); !slices.Equal(got, []string{"Taken"}) {
		t.Errorf("routes = %q", got)
	}
}

// A list only a route uses is loaded, and blocks in no profile.
func TestRoute_listNoPolicyUses(t *testing.T) {
	r := newRouting(t)
	l, err := r.Add(t.Context(), NewList{Content: "||adult.example^", Class: filter.Nuisance, Unused: true})
	r.ok(err)
	if l.Enabled || len(l.Policies) != 0 {
		t.Errorf("list = %+v, want it in no policy", l)
	}
	listed := func() bool { return r.opt.Filter.ListedIn([]int64{l.ID}, "www.adult.example") }
	if listed() {
		t.Error("a list nobody uses is loaded")
	}
	route := r.add(NewRoute{Name: "R", Lists: []int64{l.ID}, Upstreams: at("tls://192.0.2.9")})
	if !listed() || r.match("www.adult.example").Blocked {
		t.Error("the list has to be loaded and to block nothing")
	}
	if i := slices.IndexFunc(r.lists(), func(o List) bool { return o.ID == l.ID }); !r.lists()[i].Routed {
		t.Error("not shown as routed")
	}
	if err := r.Remove(t.Context(), l.ID); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), `"R"`) {
		t.Errorf("removed a list in use: %v", err)
	}
	r.ok(r.SetEnabled(t.Context(), l.ID, true))
	r.ok(r.SetEnabled(t.Context(), l.ID, false))
	if !listed() {
		t.Error("gone after a policy had it")
	}
	r.ok(r.RemoveRoute(t.Context(), route.ID))
	if listed() {
		t.Error("still loaded without the route")
	}
	r.ok(r.Remove(t.Context(), l.ID))
}

func TestStart_keepsARoutedListThatLeftTheCatalogue(t *testing.T) {
	r := newRouting(t, ads)
	id := r.idOf(ads.URL)
	r.ok(r.SetEnabled(t.Context(), id, false))
	r.add(NewRoute{Name: "R", Lists: []int64{id}, Upstreams: at("tls://192.0.2.9")})
	r.catalogue()
	r.start()
	if rs, err := r.Routes(t.Context()); err != nil || !slices.Equal(rs[0].Lists, []int64{id}) {
		t.Errorf("routes = %+v, %v", rs, err)
	}
	if ls := r.lists(); len(ls) != 1 || ls[0].CatalogID != "" || ls[0].Enabled {
		t.Errorf("lists = %+v, want the owner's own, still in no policy", ls)
	}
}

func TestRestore_routes(t *testing.T) {
	r := newRouting(t, ads)
	kept := r.add(NewRoute{Name: "Kept", Domains: []string{"old.example"}, Upstreams: at("tls://192.0.2.1")})
	r.add(NewRoute{Name: "Gone", Domains: []string{"gone.example"}, Lists: []int64{r.idOf(ads.URL)}, Upstreams: at("tls://192.0.2.1")})
	r.probed = nil
	own := ListRef{Name: "Mine", Class: filter.Nuisance}
	b := Backup{
		Catalogue: []CatalogueBackup{{ID: ads.ID, Enabled: new(false)}},
		Own:       []OwnBackup{{Name: "Mine", Content: "||adult.example^", Class: filter.Nuisance, Enabled: new(false)}},
		Allow:     []string{}, Block: []string{}, Policies: []PolicyBackup{home()},
		Routes: []RouteBackup{
			{Name: "New", Domains: []string{}, Lists: []ListRef{own, {CatalogID: ads.ID}}, Upstreams: []string{secretResolver, "tls://192.0.2.8:853"}},
			{Name: "Kept", Domains: []string{"a.example"}, Lists: []ListRef{}, Upstreams: []string{"tls://192.0.2.2:853"}},
		},
	}
	r.restore(b)
	r.wantBackup(b)
	if len(r.probed) != 0 {
		t.Errorf("probed %q: a restore has to work without internet", r.probed)
	}
	if len(r.handed) != 2 || r.handed[1].ID != kept.ID {
		t.Errorf("handed on %+v, want Kept under its id", r.handed)
	}

	raw, err := json.Marshal(b)
	r.ok(err)
	var old Backup
	r.ok(json.Unmarshal([]byte(strings.Replace(string(raw), `"routes":`, `"unknown":`, 1)), &old))
	r.restore(old)
	if got := r.names(); len(got) != 0 {
		t.Errorf("routes = %q after a file without any", got)
	}
}

func TestCheckBackup_routes(t *testing.T) {
	for want, change := range map[string]func(*RouteBackup){
		"its list 1 is not in the file":    func(b *RouteBackup) { b.Lists = []ListRef{{CatalogID: "nope"}} },
		"its list 1 is not of the class":   func(b *RouteBackup) { b.Lists = []ListRef{{Name: "Bad", Class: filter.Threat}} },
		"needs a resolver":                 func(b *RouteBackup) { b.Upstreams = nil },
		"encrypted resolvers only":         func(b *RouteBackup) { b.Upstreams = []string{"192.0.2.1"} },
		`DNS route 1 "": invalid input: a`: func(b *RouteBackup) { b.Name = "" },
	} {
		route := RouteBackup{Name: "R", Domains: []string{"a.example"}, Upstreams: []string{secretResolver}}
		change(&route)
		_, err := CheckBackup(Backup{
			Catalogue: []CatalogueBackup{}, Allow: []string{}, Block: []string{}, Policies: []PolicyBackup{home()},
			Own:    []OwnBackup{{Name: "Bad", Content: "||bad.example^", Class: filter.Threat, Enabled: new(true)}},
			Routes: []RouteBackup{route},
		})
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "k3y") {
			t.Errorf("err = %v, want %q and no key", err, want)
		}
	}
}

// Routes hands out new upstreams every time: the proxy closes the old ones.
func TestRoutes_newValues(t *testing.T) {
	r := newRouting(t)
	r.add(NewRoute{Name: "R", Domains: []string{"a.example"}, Upstreams: at("tls://192.0.2.9")})
	one, err := r.Routes(t.Context())
	r.ok(err)
	two, err := r.Routes(t.Context())
	r.ok(err)
	if reflect.ValueOf(one[0].Upstreams[0].Upstream).Pointer() == reflect.ValueOf(two[0].Upstreams[0].Upstream).Pointer() {
		t.Error("the same upstream twice")
	}
}

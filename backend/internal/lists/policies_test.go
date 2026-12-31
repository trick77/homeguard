package lists

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/catalog"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/services"
	"github.com/trick77/homeguard/internal/store"
)

var t0 = time.UnixMilli(1_800_000_000_000)

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.st.DB.ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
}

func (f *fixture) policies() []Policy {
	f.t.Helper()
	ps, err := f.Policies(f.t.Context())
	f.ok(err)
	return ps
}

func (f *fixture) policy(id int64) Policy {
	f.t.Helper()
	ps := f.policies()
	i := slices.IndexFunc(ps, func(p Policy) bool { return p.ID == id })
	if i < 0 {
		f.t.Fatalf("no policy %d", id)
	}
	return ps[i]
}

func (f *fixture) addPolicy(name string) Policy {
	f.t.Helper()
	p, err := f.AddPolicy(f.t.Context(), name)
	f.ok(err)
	return p
}

// wantUsed wants a list on or off, and used by exactly these policies.
func (f *fixture) wantUsed(id int64, on bool, by ...int64) {
	f.t.Helper()
	if l := f.byID(id); l.Enabled != on || l.Policies == nil || !slices.Equal(l.Policies, by) {
		f.t.Errorf("list %d: enabled %v by %v, want %v by %v", id, l.Enabled, l.Policies, on, by)
	}
}

func (f *fixture) wantBlocked(policy int64, name string, want bool) {
	f.t.Helper()
	if v := f.opt.Filter.Match(policy, name); v.Blocked != want {
		f.t.Errorf("%s in policy %d = %+v, want blocked %v", name, policy, v, want)
	}
}

func TestPolicies(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.setRules(everyPolicy, store.ActionAllow, "global.example")
	want := Policy{ID: 1, Name: "Default", Allow: []string{}, Block: []string{}, Lists: []int64{},
		Services: []string{}, FreeTimes: services.Schedule{}}
	if got := f.policies(); !reflect.DeepEqual(got, []Policy{want}) {
		t.Errorf("policies = %+v, want %+v", got, want)
	}

	list := f.addPasted("ads.example", filter.Nuisance)
	bad := f.addPasted("bad.example", filter.Threat)
	f.setRules(1, store.ActionBlock, "both.example")
	f.setRules(1, store.ActionAllow, " Good.Example. ", "both.example")
	_, err := f.SetPolicyPause(t.Context(), 1, 5)
	f.ok(err)
	kids := f.addPolicy(" kids ")
	want = Policy{ID: 2, Name: "kids", Allow: []string{"both.example", "good.example"}, Block: []string{},
		Lists: []int64{list.ID}, Services: []string{}, FreeTimes: services.Schedule{}}
	if !reflect.DeepEqual(kids, want) {
		t.Errorf("a new policy = %+v, want a copy without the pause: %+v", kids, want)
	}
	f.wantUsed(list.ID, true, 1, 2)
	f.wantUsed(bad.ID, true)

	// From here on they go their own ways.
	f.ok(f.RemoveRule(t.Context(), 2, "both.example", store.ActionAllow))
	f.ok(f.RemoveRule(t.Context(), 2, "good.example", store.ActionAllow))
	f.setRules(2, store.ActionBlock, "games.example")
	f.ok(f.SetPolicyList(t.Context(), 1, list.ID, false))
	f.wantUsed(list.ID, true, 2)
	f.wantBlocked(1, "games.example", false)
	f.wantBlocked(2, "games.example", true)
	f.wantBlocked(1, "ads.example", false)
	f.wantBlocked(2, "ads.example", true)
	for _, policy := range []int64{1, 2} {
		f.wantBlocked(policy, "bad.example", true)
	}
	if got := f.policy(1).Allow; !slices.Equal(got, []string{"both.example", "good.example"}) {
		t.Errorf("the default policy's domains = %q", got)
	}
	allow, block, err := f.Rules(t.Context())
	f.ok(err)
	if !slices.Equal(allow, []string{"global.example"}) || len(block) != 0 {
		t.Errorf("domains of every policy = %q, %q", allow, block)
	}
	f.setRules(everyPolicy, store.ActionBlock, "all.example")
	if p := f.policy(2); !slices.Equal(p.Block, []string{"games.example"}) || len(p.Allow) != 0 {
		t.Errorf("the domains of every policy changed those of one: %q, %q", p.Allow, p.Block)
	}
	f.wantBlocked(2, "all.example", true)

	// The default one first whatever its name, the others by name.
	f.addPolicy("Guests")
	f.ok(f.RenamePolicy(t.Context(), 1, "zzz"))
	var names []string
	for _, p := range f.policies() {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"zzz", "Guests", "kids"}) {
		t.Errorf("names = %q", names)
	}
}

// The same domain may have a rule for every policy and one in each: none of them touches another.
func TestSetRule_policiesAreIndependent(t *testing.T) {
	f := newFixture(t)
	f.start()
	kids := f.addPolicy("kids").ID
	f.setRules(everyPolicy, store.ActionBlock, "x.example")
	f.setRules(kids, store.ActionAllow, "x.example")
	f.wantBlocked(1, "x.example", true)
	f.wantBlocked(kids, "x.example", false)
	f.setRules(kids, store.ActionBlock, "y.example")
	if p := f.policy(kids); !slices.Equal(p.Allow, []string{"x.example"}) || !slices.Equal(p.Block, []string{"y.example"}) {
		t.Errorf("kids = %q, %q", p.Allow, p.Block)
	}

	f.ok(f.RemoveRule(t.Context(), 1, "x.example", store.ActionBlock)) // the default policy has none of its own
	f.wantRules(nil, []string{"x.example"})
	f.wantBlocked(kids, "x.example", false)
	f.ok(f.RemoveRule(t.Context(), everyPolicy, "x.example", store.ActionBlock))
	f.wantBlocked(1, "x.example", false)
	if got := f.policy(kids).Allow; !slices.Equal(got, []string{"x.example"}) {
		t.Errorf("kids allow %q", got)
	}
	f.setRules(everyPolicy, store.ActionBlock, "x.example")
	f.ok(f.RemoveRule(t.Context(), kids, "x.example", store.ActionAllow))
	f.wantBlocked(kids, "x.example", true)
}

func TestPolicies_refuse(t *testing.T) {
	f := newFixture(t, ads, threat)
	f.start()
	kids := f.addPolicy("kids").ID
	bad := f.lists()[1].ID
	add := func(name string) error { _, err := f.AddPolicy(t.Context(), name); return err }
	pause := func(id int64, minutes int) error {
		_, err := f.SetPolicyPause(t.Context(), id, minutes)
		return err
	}
	for what, c := range map[string]struct{ got, want error }{
		"no name":               {add(" "), ErrInvalid},
		"long name":             {add(strings.Repeat("ü", maxNameRunes+1)), ErrInvalid},
		"control character":     {add("a\nb"), ErrInvalid},
		"name taken":            {add("kids"), ErrPolicyExists},
		"rename to none":        {f.RenamePolicy(t.Context(), kids, ""), ErrInvalid},
		"rename to a taken":     {f.RenamePolicy(t.Context(), kids, "Default"), ErrPolicyExists},
		"rename unknown":        {f.RenamePolicy(t.Context(), 99, "x"), ErrPolicyNotFound},
		"rule of unknown":       {f.SetRule(t.Context(), 99, "x.example", store.ActionBlock), ErrPolicyNotFound},
		"no rule of unknown":    {f.RemoveRule(t.Context(), 99, "x.example", store.ActionBlock), ErrPolicyNotFound},
		"no domain":             {f.SetRule(t.Context(), kids, "no domain", store.ActionBlock), ErrInvalid},
		"remove the default":    {f.RemovePolicy(t.Context(), 1), ErrDefaultPolicy},
		"remove unknown":        {f.RemovePolicy(t.Context(), 99), ErrPolicyNotFound},
		"threat list":           {f.SetPolicyList(t.Context(), kids, bad, true), ErrInvalid},
		"unknown list":          {f.SetPolicyList(t.Context(), kids, 99, true), ErrNotFound},
		"list of unknown":       {f.SetPolicyList(t.Context(), 99, bad, true), ErrPolicyNotFound},
		"pause not on offer":    {pause(kids, 6), ErrInvalid},
		"pause of unknown":      {pause(99, 5), ErrPolicyNotFound},
		"resumption of unknown": {f.ResumePolicy(t.Context(), 99), ErrPolicyNotFound},
		"unknown level":         {f.SetPolicySafeSearch(t.Context(), kids, new(true), new("Strict")), ErrInvalid},
		"search of unknown":     {f.SetPolicySafeSearch(t.Context(), 99, new(true), nil), ErrPolicyNotFound},
	} {
		if !errors.Is(c.got, c.want) {
			t.Errorf("%s: %v, want %v", what, c.got, c.want)
		}
	}
	f.wantUsed(bad, false)
	f.wantSafe(map[int64]safesearch.Choice{1: {}, kids: {}})

	for i := len(f.policies()); i < maxPolicies; i++ {
		f.addPolicy(fmt.Sprint("policy ", i))
	}
	if err := add("one more"); !errors.Is(err, ErrInvalid) {
		t.Errorf("policy %d: %v", maxPolicies+1, err)
	}
	f.ok(f.RemovePolicy(t.Context(), kids))
	f.addPolicy("one more")
}

// wantSafe wants exactly these choices, handed on and in Policies.
func (f *fixture) wantSafe(want map[int64]safesearch.Choice) {
	f.t.Helper()
	if !maps.Equal(f.safe, want) {
		f.t.Errorf("handed on %+v, want %+v", f.safe, want)
	}
	got := make(map[int64]safesearch.Choice)
	for _, p := range f.policies() {
		got[p.ID] = safesearch.Choice{Search: p.SafeSearch, YouTube: p.YouTube}
	}
	if !maps.Equal(got, want) {
		f.t.Errorf("policies have %+v, want %+v", got, want)
	}
}

func TestSetPolicySafeSearch(t *testing.T) {
	type choices = map[int64]safesearch.Choice
	f := newFixture(t)
	f.start()
	f.wantSafe(choices{1: {}})
	set := func(id int64, search *bool, youtube *string) {
		t.Helper()
		f.ok(f.SetPolicySafeSearch(t.Context(), id, search, youtube))
	}
	set(1, new(true), nil)
	f.wantSafe(choices{1: {Search: true}})
	set(1, nil, new(safesearch.YouTubeModerate))
	f.wantSafe(choices{1: {Search: true, YouTube: safesearch.YouTubeModerate}})

	// A new one starts as the default one, then they go their own ways.
	kids := f.addPolicy("kids")
	if !kids.SafeSearch || kids.YouTube != safesearch.YouTubeModerate {
		t.Errorf("a new policy = %+v, want the default one's safe search", kids)
	}
	set(kids.ID, new(false), new(safesearch.YouTubeStrict))
	want := choices{1: {Search: true, YouTube: safesearch.YouTubeModerate}, kids.ID: {YouTube: safesearch.YouTubeStrict}}
	f.wantSafe(want)
	set(kids.ID, nil, nil)
	f.wantSafe(want)

	again := newFixtureOn(t, f.st)
	again.start()
	again.wantSafe(want)

	f.ok(f.RemovePolicy(t.Context(), kids.ID))
	f.wantSafe(choices{1: {Search: true, YouTube: safesearch.YouTubeModerate}})
	set(1, nil, new(safesearch.YouTubeOff))
	f.wantSafe(choices{1: {Search: true}})
}

// wantKept wants the DNS of exactly these policies on or off, handed on and in Policies.
func (f *fixture) wantKept(want map[int64]bool) {
	f.t.Helper()
	got := make(map[int64]bool)
	for _, p := range f.policies() {
		got[p.ID] = p.KeepDNS
	}
	if !maps.Equal(f.keep, want) || !maps.Equal(got, want) {
		f.t.Errorf("handed on %v, policies have %v, want %v", f.keep, got, want)
	}
}

func TestSetPolicyKeepDNS(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.wantKept(map[int64]bool{1: false})
	f.ok(f.SetPolicyKeepDNS(t.Context(), 1, true))
	f.wantKept(map[int64]bool{1: true})
	kids := f.addPolicy("kids") // starts as the default one
	if !kids.KeepDNS {
		t.Errorf("a new policy = %+v", kids)
	}
	f.ok(f.SetPolicyKeepDNS(t.Context(), 1, false))
	f.wantKept(map[int64]bool{1: false, kids.ID: true})
	if err := f.SetPolicyKeepDNS(t.Context(), 99, true); !errors.Is(err, ErrPolicyNotFound) {
		t.Errorf("an unknown policy: %v", err)
	}

	again := newFixtureOn(t, f.st)
	again.start()
	again.wantKept(map[int64]bool{1: false, kids.ID: true})
	f.ok(f.RemovePolicy(t.Context(), kids.ID))
	f.wantKept(map[int64]bool{1: false})
}

func TestRemovePolicy(t *testing.T) {
	f := newFixture(t, ads)
	f.start()
	list := f.lists()[0].ID
	kids := f.addPolicy("kids").ID
	f.ok(f.SetPolicyList(t.Context(), kids, list, true))
	f.setRules(kids, store.ActionBlock, "games.example")
	_, err := f.SetPolicyPause(t.Context(), kids, 5)
	f.ok(err)
	f.exec(`INSERT INTO device (id, policy_id, first_seen, last_seen) VALUES (1, ?, 1, 1), (2, NULL, 1, 1)`, kids)
	if f.policy(1).Devices != 1 || f.policy(kids).Devices != 1 {
		t.Errorf("policies = %+v, want one device each", f.policies())
	}
	f.wantUsed(list, true, kids)

	f.ok(f.RemovePolicy(t.Context(), kids))
	f.wantUsed(list, false)
	if n := len(f.opt.Filter.Lists()); n != 0 {
		t.Errorf("the filter uses %d lists no policy does", n)
	}
	f.wantBlocked(kids, "games.example", false)
	if until, ok := f.pauses[kids]; !ok || !until.IsZero() {
		t.Errorf("the pause of a removed policy goes on until %v", until)
	}
	if got := f.policies(); len(got) != 1 || got[0].Devices != 2 {
		t.Errorf("policies = %+v, want the default one with both devices", got)
	}
	// Its id is never given again, and nothing of it is left for the next one.
	if next := f.addPolicy("kids"); next.ID <= kids || len(next.Block) != 0 || next.Devices != 0 {
		t.Errorf("next policy = %+v", next)
	}
}

// SetEnabled is about the default policy, and a list stays in use as long as one policy uses it.
func TestSetEnabled_isTheDefaultPolicys(t *testing.T) {
	f := newFixture(t, ads, threat)
	f.start()
	list, bad := f.lists()[0].ID, f.lists()[1].ID
	kids := f.addPolicy("kids").ID
	f.ok(f.SetEnabled(t.Context(), list, true))
	f.wantUsed(list, true, 1)
	f.ok(f.SetPolicyList(t.Context(), kids, list, true))
	f.ok(f.SetEnabled(t.Context(), list, false))
	f.wantUsed(list, true, kids)
	f.ok(f.SetPolicyList(t.Context(), kids, list, false))
	f.wantUsed(list, false)
	f.ok(f.SetEnabled(t.Context(), bad, true))
	f.wantUsed(bad, true)

	own := f.addPasted("own.example", filter.Allow)
	f.wantUsed(own.ID, true, 1)
	f.ok(f.Remove(t.Context(), own.ID))
	if got := f.policy(1).Lists; len(got) != 0 {
		t.Errorf("the default policy uses %v", got)
	}
}

// A list of resolvers or search engines has a switch of its own, whatever the policies say, and blocks nothing itself.
func TestOwnSwitchClasses(t *testing.T) {
	for class, name := range map[filter.Class]string{
		filter.Resolvers: "DNS stays here", filter.Engines: "Safe Search",
	} {
		t.Run(string(class), func(t *testing.T) {
			f := newFixture(t, ads)
			f.start()
			kids := f.addPolicy("kids").ID
			l := f.addPasted("listed.example", class)
			byURL, err := f.Add(t.Context(), NewList{URL: "https://own.example/x.txt", Class: class})
			f.ok(err)
			f.wantUsed(byURL.ID, true)
			check := func(on bool) {
				t.Helper()
				f.wantUsed(l.ID, on)
				if v := f.opt.Filter.Listed(class, "listed.example"); v.Blocked != on || on && v.ListID != l.ID {
					t.Errorf("listed = %+v, want %v", v, on)
				}
				f.wantBlocked(filter.DefaultPolicy, "listed.example", false)
				f.wantBlocked(kids, "listed.example", false)
			}
			check(true)
			f.ok(f.SetEnabled(t.Context(), l.ID, false))
			check(false)
			for _, on := range []bool{true, false} {
				err := f.SetPolicyList(t.Context(), kids, l.ID, on)
				if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), name) {
					t.Errorf("switched in a policy: %v", err)
				}
			}
			f.ok(f.SetEnabled(t.Context(), l.ID, true))
			// What brings the other lists in step with the policies, and a restart, leave it on.
			f.ok(f.SetPolicyList(t.Context(), kids, f.lists()[0].ID, true))
			f.ok(f.RemovePolicy(t.Context(), kids))
			f.start()
			check(true)
			if got := f.policy(filter.DefaultPolicy).Lists; len(got) != 0 {
				t.Errorf("the default policy uses %v", got)
			}
		})
	}
}

// What a list blocked for whom stays so when the catalogue moves it to another class or merges it with an own one.
func TestSyncCatalogue_keepsWhoUsesAList(t *testing.T) {
	f := newFixture(t, ads, threat)
	f.start()
	a, b := f.lists()[0].ID, f.lists()[1].ID
	kids := f.addPolicy("kids").ID
	f.ok(f.SetPolicyList(t.Context(), kids, a, true))
	f.ok(f.SetEnabled(t.Context(), b, true))
	toThreat, toAds := ads, threat
	toThreat.Class, toAds.Class = filter.Threat, filter.Nuisance
	f.catalogue(toThreat, toAds)
	f.start()
	f.wantUsed(a, true)
	f.wantUsed(b, true, 1, kids)

	own, err := f.Add(t.Context(), NewList{URL: "https://own.example/x.txt", Class: filter.Nuisance})
	f.ok(err)
	f.wantUsed(own.ID, true, 1)
	c := catalog.Entry{ID: "c", Class: filter.Allow, URL: "https://c.example/c.txt"}
	f.catalogue(c)
	f.start()
	id := f.lists()[0].ID
	f.ok(f.SetPolicyList(t.Context(), kids, id, true))
	c.URL = "https://own.example/x.txt"
	f.catalogue(c)
	f.start()
	f.wantUsed(id, true, 1, kids)
}

func TestPolicyPause(t *testing.T) {
	f := newFixture(t)
	f.start()
	kids := f.addPolicy("kids").ID
	until, err := f.SetPolicyPause(t.Context(), kids, 30)
	f.ok(err)
	want := func(f *fixture, want time.Time) {
		t.Helper()
		if got := f.policy(kids).PausedUntil; !got.Equal(want) {
			t.Errorf("paused until %v, want %v", got, want)
		}
		if got, ok := f.pauses[kids]; !ok || !got.Equal(want) {
			t.Errorf("handed on %v, %v, want %v", got, ok, want)
		}
		if got, ok := f.pauses[1]; !ok || !got.IsZero() {
			t.Errorf("the default policy's pause = %v, %v", got, ok)
		}
	}
	if !until.Equal(t0.Add(30 * time.Minute)) {
		t.Errorf("until %v", until)
	}
	want(f, until)

	again := newFixtureOn(t, f.st)
	again.now = until.Add(-time.Millisecond)
	again.start()
	want(again, until)
	late := newFixtureOn(t, f.st)
	late.now = until
	late.start()
	want(late, time.Time{})

	f.ok(f.ResumePolicy(t.Context(), kids))
	want(f, time.Time{})
	f.ok(f.ResumePolicy(t.Context(), kids)) // without one
}

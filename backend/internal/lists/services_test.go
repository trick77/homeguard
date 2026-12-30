package lists

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/services"
)

type blocks = map[int64]services.Choice

// wantServices wants exactly these policies to block these services, handed on and in Policies.
func (f *fixture) wantServices(want blocks) {
	f.t.Helper()
	got := make(blocks)
	for _, p := range f.policies() {
		if p.Services == nil || p.FreeTimes == nil {
			f.t.Errorf("policy %d has nil for none", p.ID)
		}
		got[p.ID] = services.Choice{Blocked: p.Services, Free: p.FreeTimes}
	}
	equal := func(a, b services.Choice) bool {
		return slices.Equal(a.Blocked, b.Blocked) && slices.Equal(a.Free, b.Free)
	}
	if !maps.EqualFunc(f.services, want, equal) || !maps.EqualFunc(got, want, equal) {
		f.t.Errorf("handed on %v, policies have %v, want %v", f.services, got, want)
	}
}

func TestSetPolicyServices(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.wantServices(blocks{1: {}})
	late := services.FreeTime{Weekday: 5, From: 1350, To: 60}
	early := services.FreeTime{Weekday: 1, From: 1080, To: 1140}

	f.ok(f.SetPolicyServices(t.Context(), 1, []string{"twitch", "tiktok", "twitch"}, services.Schedule{late, early}))
	first := services.Choice{Blocked: []string{"tiktok", "twitch"}, Free: services.Schedule{early, late}}
	f.wantServices(blocks{1: first})

	// A new one starts as the default one, then they go their own ways; a nil part stays.
	kids := f.addPolicy("kids").ID
	f.wantServices(blocks{1: first, kids: first})
	f.ok(f.SetPolicyServices(t.Context(), 1, nil, services.Schedule{}))
	f.ok(f.SetPolicyServices(t.Context(), kids, []string{}, nil))
	want := blocks{1: {Blocked: first.Blocked}, kids: {Free: first.Free}}
	f.wantServices(want)

	for what, err := range map[string]error{
		"an unknown service": f.SetPolicyServices(t.Context(), 1, []string{"tiktok", "nosuch"}, nil),
		"an overlap":         f.SetPolicyServices(t.Context(), 1, nil, services.Schedule{late, late}),
	} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := f.SetPolicyServices(t.Context(), 99, []string{}, nil); !errors.Is(err, ErrPolicyNotFound) {
		t.Errorf("an unknown policy: %v", err)
	}
	f.wantServices(want)

	// One another version knew stays in the database and does nothing.
	f.exec(`INSERT INTO policy_service (policy_id, service) VALUES (1, 'gone')`)
	again := newFixtureOn(t, f.st)
	again.start()
	again.wantServices(want)

	f.ok(f.RemovePolicy(t.Context(), kids))
	f.wantServices(blocks{1: want[1]})
	var left int
	f.ok(f.st.DB.QueryRowContext(t.Context(), `SELECT count(*) FROM policy_free_time`).Scan(&left))
	if left != 0 {
		t.Errorf("%d free times of the removed policy are left", left)
	}
}

func TestPolicies_servicesFreeUntil(t *testing.T) {
	f := newFixture(t)
	f.now = time.Date(2026, 3, 2, 22, 29, 0, 0, time.UTC) // a Monday
	f.start()
	f.ok(f.SetPolicyServices(t.Context(), 1, []string{"tiktok"}, services.Schedule{{Weekday: 1, From: 1350, To: 1440}}))
	if got := f.policy(1).ServicesFreeUntil; !got.IsZero() {
		t.Errorf("a minute before: %v", got)
	}
	f.now = f.now.Add(time.Minute)
	if got, want := f.policy(1).ServicesFreeUntil, time.Date(2026, 3, 3, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("free until %v, want %v", got, want)
	}
}

func TestRestore_services(t *testing.T) {
	f := newFixture(t)
	f.start()
	kids := f.addPolicy("Kids")
	b := Backup{Catalogue: []CatalogueBackup{}, Own: []OwnBackup{}, Allow: []string{}, Block: []string{},
		Policies: []PolicyBackup{home(), policyBackup("Kids")}}
	choice := services.Choice{
		Blocked: []string{"tiktok", "twitch"}, Free: services.Schedule{{Weekday: 1, From: 1350, To: 1440}},
	}
	b.Policies[1].Services, b.Policies[1].FreeTimes = choice.Blocked, choice.Free
	raw, err := json.Marshal(b)
	f.ok(err)
	const part = `,"services":["tiktok","twitch"],"freeTimes":[{"weekday":1,"from":"22:30","to":"24:00"}]`
	if !strings.Contains(string(raw), part) {
		t.Fatalf("file = %s", raw)
	}
	load := func(text string) {
		t.Helper()
		var file Backup
		f.ok(json.Unmarshal([]byte(text), &file))
		f.restore(file)
	}
	load(string(raw))
	f.wantServices(blocks{filter.DefaultPolicy: {}, kids.ID: choice})
	if got := f.backup(); !reflect.DeepEqual(got, b) {
		t.Errorf("backup = %+v", got)
	}

	// A service of another version is left out.
	load(strings.Replace(string(raw), `"twitch"`, `"nosuch"`, 1))
	f.wantServices(blocks{filter.DefaultPolicy: {}, kids.ID: {Blocked: []string{"tiktok"}, Free: choice.Free}})

	// A file from before has none: nothing is blocked, also where something was.
	load(strings.Replace(string(raw), part, "", 1))
	f.wantServices(blocks{filter.DefaultPolicy: {}, kids.ID: {}})

	b.Policies[1].FreeTimes = services.Schedule{{Weekday: 9, From: 1, To: 2}}
	if _, err := CheckBackup(b); !errors.Is(err, ErrInvalid) {
		t.Errorf("a wrong free time: %v", err)
	}
}

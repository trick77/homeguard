package httpapi

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/services"
	"github.com/trick77/homeguard/internal/store"
)

func TestServices(t *testing.T) {
	f := signedIn(t)
	b := get[servicesBody](f, "services")
	if !slices.Equal(b.Services, services.All()) || !slices.ContainsFunc(b.Services, func(s services.Service) bool {
		return s == services.Service{ID: "tiktok", Name: "TikTok", Group: "social"}
	}) {
		t.Errorf("services = %+v", b.Services)
	}
	if now, err := time.Parse(time.RFC3339, b.Now); err != nil || !now.Equal(f.now.Truncate(time.Second)) {
		t.Errorf("now = %q, %v", b.Now, err)
	}
}

func TestPolicies_services(t *testing.T) {
	f := signedIn(t)
	weekday := (int(f.now.Weekday())+6)%7 + 1
	f.call("PUT", "policies/1", `{"services":["twitch","tiktok"]}`, 204)
	p := f.policies()[0]
	if !slices.Equal(p.Services, []string{"tiktok", "twitch"}) || len(p.FreeTimes) != 0 || p.ServicesFreeUntil != nil {
		t.Errorf("policy = %+v", p)
	}
	free := services.Schedule{{Weekday: weekday, From: 0, To: 1440}}
	f.call("PUT", "policies/1", fmt.Sprintf(`{"freeTimes":[{"weekday":%d,"from":"00:00","to":"24:00"}]}`, weekday), 204)
	p = f.policies()[0]
	y, m, d := f.now.Date()
	midnight := time.Date(y, m, d+1, 0, 0, 0, 0, f.now.Location())
	if len(p.Services) != 2 || !slices.Equal(p.FreeTimes, free) || p.ServicesFreeUntil == nil ||
		!p.ServicesFreeUntil.Equal(midnight) {
		t.Errorf("policy = %+v, want free until %v", p, midnight)
	}

	// What is wrong with a part changes nothing.
	f.call("PUT", "policies/1", `{"name":"Other","services":["nosuch"]}`, 400)
	if got := f.policies()[0]; !reflect.DeepEqual(got, p) {
		t.Errorf("policy = %+v\nwant %+v", got, p)
	}
}

func TestLookup_service(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	f.call("PUT", "policies/2", `{"services":["tiktok"]}`, 204)
	f.call("PUT", "policies/2/rules/ok.tiktok.com", `{"action":"allow"}`, 204)
	for query, want := range map[string]*serviceLookup{
		"www.tiktok.com&policy=2": {Name: "TikTok", Domain: "tiktok.com"},
		"ok.tiktok.com&policy=2":  nil, // the owner's allow lifts it
		"twitch.tv&policy=2":      nil,
		"www.tiktok.com":          nil,
	} {
		if got := get[lookupBody](f, "lookup?domain="+query).Service; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", query, got, want)
		}
	}
}

func TestBlockedService(t *testing.T) {
	for _, tc := range []struct{ note, rule, want string }{
		{store.NoteService, "tiktok.com", "TikTok"},
		{store.NoteService, "removed.example", ""},
		{store.NoteFrozen, "tiktok.com", ""},
	} {
		if got := blockedService(tc.note, tc.rule); got != tc.want {
			t.Errorf("%s, %s: %q, want %q", tc.note, tc.rule, got, tc.want)
		}
	}
}

package httpapi

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/services"
)

func (f *fixture) paste(class filter.Class, rule string) listBody {
	f.t.Helper()
	return parse[listBody](f.t, f.call("POST", "lists", fmt.Sprintf(`{"content":%q,"class":%q}`, rule, class), 201))
}

func (f *fixture) policies() []policyBody {
	f.t.Helper()
	return get[policiesBody](f, "policies").Policies
}

// devicePolicies maps the devices to their policies.
func (f *fixture) devicePolicies() map[int64]int64 {
	f.t.Helper()
	out := map[int64]int64{}
	for _, d := range get[devicesBody](f, "devices").Devices {
		out[d.ID] = d.Policy
	}
	return out
}

func TestPolicies(t *testing.T) {
	f := signedIn(t)
	f.household()
	if raw := f.call("GET", "policies", "", 200).Body.String(); strings.TrimSpace(raw) != `{"policies":[{"id":1,`+
		`"name":"Default","default":true,"allow":[],"block":[],"lists":[],"safeSearch":false,"youtube":"",`+
		`"keepDns":false,"pausedUntil":null,"devices":2,"services":[],"freeTimes":[],"servicesFreeUntil":null}]}` {
		t.Errorf("policies = %s", raw)
	}
	list := f.paste(filter.Nuisance, "games.example")
	threat := f.paste(filter.Threat, "bad.example")
	kids := parse[policyBody](t, f.call("POST", "policies", `{"name":"Kids"}`, 201))
	copied := policyBody{ID: 2, Name: "Kids", Allow: []string{}, Block: []string{}, Lists: []int64{list.ID},
		Services: []string{}, FreeTimes: services.Schedule{}}
	if !reflect.DeepEqual(kids, copied) {
		t.Errorf("new policy = %+v, want %+v", kids, copied)
	}
	f.call("POST", "policies", `{"name":"Kids"}`, 409)
	f.call("PUT", "policies/2/rules/Good.example", `{"action":"allow"}`, 204)
	f.call("PUT", "policies/2/rules/chat.example", `{"action":"block"}`, 204)
	f.call("PUT", "policies/2", `{"name":"Children"}`, 204)
	f.call("PUT", fmt.Sprintf("policies/1/lists/%d", list.ID), `{"enabled":false}`, 204)
	f.call("PUT", fmt.Sprintf("policies/2/lists/%d", threat.ID), `{"enabled":true}`, 400)
	f.call("PUT", "devices/1/policy", `{"policy":2}`, 204)

	want := []policyBody{
		{ID: 1, Name: "Default", Default: true, Allow: []string{}, Block: []string{}, Lists: []int64{}, Devices: 1,
			Services: []string{}, FreeTimes: services.Schedule{}},
		{ID: 2, Name: "Children", Allow: []string{"good.example"}, Block: []string{"chat.example"},
			Lists: []int64{list.ID}, Devices: 1, Services: []string{}, FreeTimes: services.Schedule{}},
	}
	if got := f.policies(); !reflect.DeepEqual(got, want) {
		t.Errorf("policies = %+v\nwant %+v", got, want)
	}
	uses := map[int64][]int64{list.ID: {2}, threat.ID: {}}
	for _, l := range get[listsBody](f, "lists").Lists {
		if by, ok := uses[l.ID]; ok && (!l.Enabled || l.Policies == nil || !slices.Equal(l.Policies, by)) {
			t.Errorf("list %d: enabled %v by %v, want by %v", l.ID, l.Enabled, l.Policies, by)
		}
	}

	// What a device gets is what its policy says; a threat list counts for all.
	laptop, other := netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.20")
	for name, blocked := range map[string][2]bool{ // by the default policy, by Children
		"games.example": {false, true}, "chat.example": {false, true}, "bad.example": {true, true},
	} {
		got := [2]bool{
			get[lookupBody](f, "lookup?domain="+name).Blocked, get[lookupBody](f, "lookup?policy=2&domain="+name).Blocked,
		}
		if got != blocked || get[lookupBody](f, "lookup?policy=1&domain="+name).Blocked != blocked[0] {
			t.Errorf("lookup of %s: blocked %v, want %v", name, got, blocked)
		}
		if got := [2]bool{
			f.filter.Match(f.devices.Policy(other), name).Blocked, f.filter.Match(f.devices.Policy(laptop), name).Blocked,
		}; got != blocked {
			t.Errorf("%s: blocked %v for the two devices, want %v", name, got, blocked)
		}
	}
	if got, want := f.devicePolicies(), (map[int64]int64{1: 2, 2: 1}); !reflect.DeepEqual(got, want) {
		t.Errorf("devices' policies = %v, want %v", got, want)
	}

	f.call("DELETE", "policies/2", "", 204)
	if got, want := f.devicePolicies(), (map[int64]int64{1: 1, 2: 1}); !reflect.DeepEqual(got, want) {
		t.Errorf("devices' policies = %v after the removal, want %v", got, want)
	}
	if p := f.devices.Policy(laptop); p != filter.DefaultPolicy {
		t.Errorf("the laptop is still in policy %d", p)
	}
	if got := f.policies(); len(got) != 1 || got[0].Devices != 2 {
		t.Errorf("policies = %+v", got)
	}
	f.call("GET", "lookup?domain=x.example&policy=2", "", 400)
}

func TestPolicyRules(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	want := func(allow, block []string) {
		t.Helper()
		if p := f.policies()[1]; !slices.Equal(p.Allow, allow) || !slices.Equal(p.Block, block) {
			t.Errorf("rules = %q, %q, want %q, %q", p.Allow, p.Block, allow, block)
		}
		if p := f.policies()[0]; len(p.Allow) != 0 || len(p.Block) != 0 {
			t.Errorf("the default policy has them too: %+v", p)
		}
		if b := get[rulesBody](f, "rules"); len(b.Allow) != 0 || len(b.Block) != 0 {
			t.Errorf("they count for every policy: %+v", b)
		}
	}
	f.call("PUT", "policies/2/rules/Games.example", `{"action":"block"}`, 204)
	f.call("PUT", "policies/2/rules/chat.example", `{"action":"block"}`, 204)
	want(nil, []string{"chat.example", "games.example"})
	if !f.filter.Match(2, "chat.example").Blocked || f.filter.Match(filter.DefaultPolicy, "chat.example").Blocked {
		t.Error("chat.example is not blocked in Kids alone")
	}
	f.call("PUT", "policies/2/rules/chat.example", `{"action":"allow"}`, 204)
	want([]string{"chat.example"}, []string{"games.example"})
	f.call("DELETE", "policies/2/rules/games.example?action=allow", "", 204)
	f.call("DELETE", "policies/2/rules/games.example", "", 400)
	want([]string{"chat.example"}, []string{"games.example"})
	for range 2 { // gone already the second time
		f.call("DELETE", "policies/2/rules/games.example?action=block", "", 204)
		want([]string{"chat.example"}, nil)
	}

	// Id 0 stands for every policy inside, no route may pass it on.
	for _, id := range []string{"0", "99", "x"} {
		f.call("PUT", "policies/"+id+"/rules/x.example", `{"action":"block"}`, 404)
		f.call("DELETE", "policies/"+id+"/rules/x.example?action=block", "", 404)
	}
	want([]string{"chat.example"}, nil)

	// A policy's own domains no longer come with the policy.
	f.call("PUT", "policies/2", `{"name":"Teens","allow":[],"block":["x.example"]}`, 204)
	want([]string{"chat.example"}, nil)
}

// A rewrite's target is judged by the policy asked for as well.
func TestLookup_rewriteTargetByPolicy(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	f.call("PUT", "policies/2/rules/games.example", `{"action":"block"}`, 204)
	f.call("POST", "rewrites", `{"domain":"alias.example","answer":"games.example"}`, 201)
	for policy, want := range map[int]bool{1: false, 2: true} {
		b := get[lookupBody](f, fmt.Sprintf("lookup?domain=alias.example&policy=%d", policy))
		if b.RewriteTarget == nil || b.RewriteTarget.Blocked != want {
			t.Errorf("policy %d: target = %+v, want blocked %v", policy, b.RewriteTarget, want)
		}
	}
}

func TestChangePolicy_unknownYouTubeLevelChangesNothing(t *testing.T) {
	f := signedIn(t)
	before := f.policies()
	const change = `{"name":"Other","safeSearch":true,"youtube":%q}`
	f.call("PUT", "policies/1", fmt.Sprintf(change, "off"), 400)
	if got := f.policies(); !reflect.DeepEqual(got, before) {
		t.Errorf("policies = %+v\nwant %+v", got, before)
	}
	f.call("PUT", "policies/1", fmt.Sprintf(change, "strict"), 204) // the level was all that was wrong
}

func TestPolicies_keepDNS(t *testing.T) {
	f := signedIn(t)
	want := func(want ...bool) {
		t.Helper()
		var got []bool
		for _, p := range f.policies() {
			got = append(got, p.KeepDNS)
		}
		if !slices.Equal(got, want) {
			t.Errorf("policies = %v, want %v", got, want)
		}
	}
	f.call("PUT", "policies/1", `{"keepDns":true}`, 204)
	want(true)
	if kids := parse[policyBody](t, f.call("POST", "policies", `{"name":"Kids"}`, 201)); !kids.KeepDNS {
		t.Errorf("new policy = %+v", kids)
	}
	f.call("PUT", "policies/1", `{"keepDns":false}`, 204)
	want(false, true)
	f.call("PUT", "policies/2", `{"name":"Children","safeSearch":true}`, 204) // a missing one stays
	want(false, true)
}

func TestLookup_keepDNS(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	f.call("PUT", "policies/2", `{"keepDns":true}`, 204)
	f.call("PUT", "policies/2/rules/dns.quad9.net", `{"action":"allow"}`, 204)
	f.call("PUT", "policies/2/rules/dns.google", `{"action":"block"}`, 204)
	for _, tc := range []struct{ query, host, provider string }{
		{"mozilla.cloudflare-dns.com&policy=2", "cloudflare-dns.com", "Cloudflare"},
		{"Mask.iCloud.com.&policy=2", "mask.icloud.com", "iCloud Private Relay"},
		{"dns.google&policy=2", "dns.google", "Google"}, // blocked as well
		{"dns.quad9.net&policy=2", "", ""},              // the owner's allow lifts it
		{"www.icloud.com&policy=2", "", ""},
		{"cloudflare-dns.com&policy=1", "", ""},
		{"cloudflare-dns.com", "", ""},
	} {
		if b := get[lookupBody](f, "lookup?domain="+tc.query); b.KeepDNS != tc.host || b.KeepDNSName != tc.provider {
			t.Errorf("%s: %q of %q, want %q of %q", tc.query, b.KeepDNS, b.KeepDNSName, tc.host, tc.provider)
		}
	}
	if got := f.call("GET", "lookup?domain=www.icloud.com&policy=2", "", 200).Body.String(); strings.Contains(got, "keepDns") {
		t.Errorf("body = %s", got)
	}
}

func TestPolicyPause(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	until := t0.Add(30 * time.Minute)
	b := parse[policyPauseBody](t, f.call("PUT", "policies/2/pause", `{"minutes":30}`, 200))
	if b.PausedUntil == nil || !b.PausedUntil.Equal(until) {
		t.Errorf("paused until %v, want %v", b.PausedUntil, until)
	}
	want := func(want ...pausedPolicy) {
		t.Helper()
		o := get[overviewBody](f, "overview")
		if !slices.Equal(o.PausedPolicies, want) || o.PausedUntil != nil {
			t.Errorf("overview: paused %+v and until %v, want %+v", o.PausedPolicies, o.PausedUntil, want)
		}
		if ps := f.policies(); (ps[1].PausedUntil != nil) != (len(want) > 0) || ps[0].PausedUntil != nil {
			t.Errorf("policies = %+v", ps)
		}
	}
	want(pausedPolicy{ID: 2, Name: "Kids", PausedUntil: until})
	f.now = until // it ends by itself
	want()
	f.now = t0
	want(pausedPolicy{ID: 2, Name: "Kids", PausedUntil: until})
	if b := parse[policyPauseBody](t, f.call("DELETE", "policies/2/pause", "", 200)); b.PausedUntil != nil {
		t.Errorf("resumed, but paused until %v", b.PausedUntil)
	}
	want()
}

// A pause is no blind spot: the overview stays calm, its check does not.
func TestOverview_pausedPolicies(t *testing.T) {
	f := signedIn(t)
	f.serveList(filter.Threat, "bad.example")
	blocking := func(state, checkState, text string) {
		t.Helper()
		want := checkBody{"blocking", checkState, text}
		if got := f.wantOverview(state).check("blocking"); got != want {
			t.Errorf("check = %+v, want %+v", got, want)
		}
	}
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	blocking("calm", "ok", "Blocking: on")
	f.call("PUT", "policies/2/pause", `{"minutes":30}`, 200)
	blocking("calm", "warn", "Blocking is paused for profile Kids.")
	f.call("PUT", "policies/1/pause", `{"minutes":30}`, 200)
	blocking("calm", "warn", "Blocking is paused for 2 profiles.")
	f.call("PUT", "pause", `{"minutes":5}`, 200)
	blocking("paused", "warn", "Blocking: paused")
	f.now = t0.Add(30 * time.Minute)
	blocking("calm", "ok", "Blocking: on")
}

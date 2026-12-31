package httpapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/incident"
	"github.com/trick77/homeguard/internal/oui"
)

func (f *fixture) signalIDs(params string) []int64 {
	f.t.Helper()
	ids := []int64{}
	for _, s := range get[signalsBody](f, "signals"+params).Signals {
		ids = append(ids, s.ID)
	}
	return ids
}

func TestSignals(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	for params, want := range map[string][]int64{
		"": {1, 2}, "?state=open": {1, 2}, "?state=closed": {3}, "?state=all": {1, 3, 2}, "?device=2": {},
		"?state=all&device=2": {3}, "?device=1": {1, 2}, "?state=all&device=99": {},
		"?kind=nx_burst": {2}, "?kind=lookup_data": {}, "?state=all&kind=lookup_data": {3}, "?device=2&kind=nx_burst": {},
	} {
		if got := f.signalIDs(params); !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", params, got, want)
		}
	}

	b := get[signalsBody](f, "signals?state=all")
	if b.Total != 3 {
		t.Errorf("total = %d, want 3", b.Total)
	}
	s := b.Signals[0]
	if s.DeviceID != 1 || s.DeviceName != "laptop" || s.DeviceIP != "192.168.1.10" || s.Kind != "new_destination" ||
		s.Subject != "fresh.example" || s.State != "open" || s.Count != 2 || !s.FirstSeen.Equal(t0.Add(-time.Hour)) ||
		!s.LastSeen.Equal(t0.Add(-2*time.Minute)) || s.IncidentID != nil ||
		s.Reason != behaviour.Reason("new_destination", "fresh.example", "{}") {
		t.Errorf("signal = %+v", s)
	}
	if s.RegisteredAt == nil || !s.RegisteredAt.Equal(t0.Add(-48*time.Hour)) {
		t.Errorf("registered at %v", s.RegisteredAt)
	}
	if e := b.Signals[1]; e.IncidentID == nil || *e.IncidentID != 3 || e.RegisteredAt != nil || e.State != "escalated" {
		t.Errorf("escalated = %+v", e)
	}
	if n := b.Signals[2]; n.RegisteredAt != nil || !strings.Contains(n.Reason, "47 names") {
		t.Errorf("burst = %+v", n)
	}
}

func TestSignals_verdict(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	f.exec(`UPDATE signal SET verdict = 'likely_harmless', damped = 1 WHERE id = 1`)
	b := get[struct{ Signals []map[string]json.RawMessage }](f, "signals")
	if len(b.Signals) != 2 { // a damped one stays in the list
		t.Fatalf("signals = %v", b.Signals)
	}
	for i, want := range [][2]string{{`"likely_harmless"`, "true"}, {"null", "false"}} {
		if s := b.Signals[i]; string(s["verdict"]) != want[0] || string(s["damped"]) != want[1] {
			t.Errorf("signal %d: verdict %s, damped %s, want %v", i, s["verdict"], s["damped"], want)
		}
	}
}

func TestSignals_subjectName(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.exec(`INSERT INTO signal (id, device_id, kind, subject, state, first_seen, last_seen) VALUES
		(1, 1, 'bypass', 'private-relay', 'open', 4, 4), (2, 1, 'bypass', 'nobody', 'open', 3, 3),
		(3, 1, 'beacon', 'google', 'open', 2, 2), (4, 1, 'vpn', 'nordvpn', 'open', 1, 1)`)
	f.exec(`INSERT INTO normal (id, device_id, kind, subject, source, created_at, last_seen) VALUES
		(1, 1, 'bypass', 'google', 'owner', 2, 2), (2, 1, 'beacon', 'google', 'owner', 1, 1)`)
	var got []string
	for _, s := range get[signalsBody](f, "signals").Signals {
		got = append(got, s.SubjectName)
	}
	for _, n := range get[normalsBody](f, "normals").Normals {
		got = append(got, n.SubjectName)
	}
	if want := []string{"iCloud Private Relay", "", "", "NordVPN", "Google", ""}; !slices.Equal(got, want) {
		t.Errorf("names = %q, want %q", got, want)
	}
}

func TestSignals_countsThoseCutOff(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	const more = maxSignals + 4
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen)
		SELECT 1, 'beacon', i || '.example', 'open', 1, 1 FROM n`, more)
	for params, want := range map[string]incidentsCount{
		"": {maxSignals, more + 2}, "?state=all": {maxSignals, more + 3}, "?device=1": {maxSignals, more + 2},
		"?state=closed": {1, 1},
	} {
		b := get[signalsBody](f, "signals"+params)
		if got := (incidentsCount{len(b.Signals), b.Total}); got != want {
			t.Errorf("%q = %+v, want %+v", params, got, want)
		}
	}
}

func TestSignals_sort(t *testing.T) {
	f := signedIn(t)
	f.sortedDevices()
	// The ids of the two providers would come last, their names do not: Cloudflare WARP, iCloud Private Relay.
	f.exec(`INSERT INTO signal (id, device_id, kind, subject, state, count, first_seen, last_seen) VALUES
		(1, 1, 'beacon', 'Beta.example', 'open', 5, 10, 50), (2, 2, 'vpn', 'warp', 'open', 2, 30, 30),
		(3, 3, 'bypass', 'private-relay', 'open', 5, 20, 30), (4, 1, 'beacon', 'd.example', 'open', 1, 20, 20),
		(5, 2, 'bypass', 'nobody', 'open', 2, 5, 10), (6, 2, 'beacon', 'warp', 'expired', 9, 99, 99)`)
	want := func(params string, want ...int64) {
		t.Helper()
		if got := f.signalIDs(params); !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", params, got, want)
		}
	}
	want("", 1, 3, 2, 4, 5)
	want("?dir=desc", 1, 3, 2, 4, 5)
	want("?dir=asc", 5, 4, 3, 2, 1)
	want("?sort=last", 1, 3, 2, 4, 5)
	want("?sort=first", 2, 3, 4, 1, 5)
	want("?sort=first&dir=asc", 5, 1, 3, 4, 2)
	want("?sort=count", 1, 3, 2, 5, 4)
	want("?sort=count&dir=asc", 4, 2, 5, 1, 3)
	want("?sort=device", 3, 2, 5, 1, 4)
	want("?sort=device&dir=desc", 1, 4, 2, 5, 3)
	want("?sort=domain", 1, 2, 4, 3, 5)
	want("?sort=domain&dir=desc", 5, 3, 4, 2, 1)
	want("?sort=domain&state=all", 1, 2, 4, 3, 5, 6) // "warp" of another kind is a domain
	want("?sort=domain&device=2&kind=vpn", 2)
	for _, params := range []string{"?sort=kind", "?sort=s.count", "?dir=up", "?sort=count&dir=DESC"} {
		f.call("GET", "signals"+params, "", 400)
	}
}

func TestSignals_sortsBeforeTheCut(t *testing.T) {
	f := signedIn(t)
	f.sortedDevices()
	const all = maxSignals + 4
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
		INSERT INTO signal (device_id, kind, subject, state, count, first_seen, last_seen)
		SELECT 1, 'beacon', i || '.example', 'open', ?1 + 1 - i, 1, i FROM n`, all) // the older, the higher the count
	b := get[signalsBody](f, "signals?sort=count&dir=desc")
	if len(b.Signals) != maxSignals || b.Total != all {
		t.Fatalf("%d of %d, want %d of %d", len(b.Signals), b.Total, maxSignals, all)
	}
	for n, s := range b.Signals {
		if int(s.Count) != all-n {
			t.Fatalf("count %d at %d, want %d", s.Count, n, all-n)
		}
	}
}

func TestSignals_figuresGoBeyondTheCut(t *testing.T) {
	f := signedIn(t)
	f.sortedDevices()
	const damped = maxSignals + 4
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO signal (device_id, kind, subject, state, count, first_seen, last_seen, counted_at, damped)
		SELECT 1, 'beacon', i || '.example', 'open', 9, 1, 1, 1, 1 FROM n`, damped)
	// The latest, with the lowest counts. The second waits for its verdict.
	f.exec(`INSERT INTO signal (device_id, kind, subject, state, count, first_seen, last_seen, counted_at, damped) VALUES
		(1, 'beacon', 'a.example', 'open', 1, 1, 9, 1, 0), (1, 'beacon', 'b.example', 'open', 1, 1, 9, NULL, 0),
		(2, 'vpn', 'nordvpn', 'open', 1, 1, 9, 1, 0), (2, 'beacon', 'c.example', 'open', 1, 1, 9, 1, 1),
		(2, 'beacon', 'd.example', 'dismissed', 1, 1, 9, 1, 0), (2, 'beacon', 'e.example', 'expired', 1, 1, 9, 1, 1)`)

	for _, s := range get[signalsBody](f, "signals?sort=count").Signals {
		if !s.Damped {
			t.Fatalf("signal %d is not damped, all before the cut should be", s.ID)
		}
	}
	type figures struct{ total, unusual, damped int }
	for params, want := range map[string]figures{
		"state=open":            {damped + 4, 3, damped + 1},
		"state=closed":          {2, 0, 0},
		"state=all":             {damped + 6, 3, damped + 1},
		"device=1":              {damped + 2, 2, damped},
		"device=2":              {2, 1, 1},
		"kind=beacon":           {damped + 3, 2, damped + 1},
		"kind=vpn":              {1, 1, 0},
		"device=2&kind=beacon":  {1, 0, 1},
		"device=99&state=all":   {},
		"device=2&state=closed": {2, 0, 0},
	} {
		for _, order := range []string{"", "&sort=count", "&sort=count&dir=asc", "&sort=domain"} {
			b := get[signalsBody](f, "signals?"+params+order)
			if got := (figures{b.Total, b.Unusual, b.Damped}); got != want {
				t.Errorf("%q = %+v, want %+v", params+order, got, want)
			}
		}
	}
}

func TestSignalActions(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	f.call("POST", "signals/1/dismiss", "", 204)
	f.call("POST", "signals/1/dismiss", "", 404) // closed already
	f.call("POST", "signals/2/normal", "", 204)
	if got := f.signalIDs(""); len(got) != 0 {
		t.Errorf("still open: %v", got)
	}
	states := map[int64]string{}
	for _, s := range get[signalsBody](f, "signals?state=closed").Signals {
		states[s.ID] = s.State
	}
	if states[1] != "dismissed" || states[2] != "normal" {
		t.Errorf("states = %v", states)
	}

	ns := get[normalsBody](f, "normals").Normals
	if len(ns) != 2 || ns[1].ID != 1 { // the newest first, what was learned not at all
		t.Fatalf("normals = %+v", ns)
	}
	want := normalBody{
		ID: ns[0].ID, DeviceID: 1, DeviceName: "laptop", DeviceIP: "192.168.1.10", Kind: "nx_burst", CreatedAt: t0,
	}
	if ns[0] != want {
		t.Errorf("normal = %+v, want %+v", ns[0], want)
	}
	f.call("DELETE", "normals/1", "", 204)
	f.call("DELETE", "normals/1", "", 404)
	f.call("DELETE", "normals/2", "", 404) // learned, not the owner's word
	if ns := get[normalsBody](f, "normals").Normals; len(ns) != 1 || ns[0] != want {
		t.Errorf("normals = %+v", ns)
	}
}

func TestBehaviourSettings(t *testing.T) {
	f := signedIn(t)
	want := func(want string, rec []byte) {
		t.Helper()
		if got := strings.TrimSpace(string(rec)); got != want {
			t.Errorf("settings = %s, want %s", got, want)
		}
	}
	read := func() []byte { return f.call("GET", "behaviour", "", 200).Body.Bytes() }
	want(`{"sensitivity":"normal","digestHour":8,"rdap":true,"weeklySummary":true}`, read())
	const changed = `{"sensitivity":"high","digestHour":0,"rdap":false,"weeklySummary":false}`
	want(changed, f.call("PUT", "behaviour", changed, 200).Body.Bytes())
	f.call("PUT", "behaviour", `{"sensitivity":"max","digestHour":1,"rdap":true,"weeklySummary":true}`, 400)
	want(changed, read())
}

func TestDevices_listsAFrozenOneThatIsSilent(t *testing.T) {
	f := signedIn(t)
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen, frozen_at) VALUES
		(1, 'gone', ?1, ?1, NULL), (2, 'tv', ?1, ?1, ?1)`, at(8*24*time.Hour))
	if ds := get[devicesBody](f, "devices").Devices; len(ds) != 1 || ds[0].ID != 2 || ds[0].FrozenAt == nil {
		t.Errorf("devices = %+v, want the frozen one", ds)
	}
}

func TestDevices_behaviour(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	const mac = "00:00:0c:11:22:33"
	vendor, known := oui.Vendor(mac)
	if !known {
		t.Fatalf("the registry has no vendor for %s", mac)
	}
	f.exec(`UPDATE device SET mac = ?, active_days = 7, learned_at = ? WHERE id = 2`, mac, at(time.Hour))
	f.exec(`UPDATE device SET active_days = 3 WHERE id = 1`)
	// Not seen for long, but the first still has something open.
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (3, 'odd', ?1, ?1), (4, 'gone', ?1, ?1)`,
		at(8*24*time.Hour))
	f.exec(`INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, counted_at, damped) VALUES
		(3, 'beacon', 'x.example', 'open', 1, 1, 1, 0), (4, 'beacon', 'x.example', 'dismissed', 1, 1, 1, 0),
		(2, 'beacon', 'damped.example', 'open', 1, 1, 1, 1), (2, 'beacon', 'waiting.example', 'open', 1, 1, NULL, 0)`)
	f.exec(`UPDATE device SET kind = 'camera' WHERE id = 2`)

	ds := get[devicesBody](f, "devices").Devices
	if len(ds) != 3 || ds[0].ID != 1 || ds[1].ID != 2 || ds[2].ID != 3 {
		t.Fatalf("devices = %+v", ds)
	}
	if ds[0].Kind != "" || ds[1].Kind != "camera" {
		t.Errorf("kinds = %q and %q", ds[0].Kind, ds[1].Kind)
	}
	if d := ds[0]; d.Vendor != "" || !d.RandomMAC || d.OpenSignals != 2 || d.Learning != (learningBody{"learning", 3, nil}) {
		t.Errorf("laptop = %+v", d)
	}
	d := ds[1]
	if d.Vendor != vendor || d.RandomMAC || d.OpenSignals != 0 || d.Learning.State != "watching" ||
		d.Learning.ActiveDays != 7 || d.Learning.LearnedAt == nil || !d.Learning.LearnedAt.Equal(t0.Add(-time.Hour)) {
		t.Errorf("watched = %+v", d)
	}
	if d := ds[2]; d.Vendor != "" || d.RandomMAC || d.OpenSignals != 1 {
		t.Errorf("without a MAC = %+v", d)
	}
}

func TestIncident_behaviour(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	f.query(time.Minute, 2, "behaviour", "allowed", "", nil) // a name like the indicator is no lookup of it
	d := get[incidentDetail](f, "incidents/3")
	if d.Kind != "behaviour" || d.ListID != 0 || d.ListName != "" || len(d.Lookups) != 0 {
		t.Errorf("incident = %+v", d)
	}
	if len(d.Signals) != 1 || d.Signals[0].ID != 3 || d.Signals[0].Subject != "tunnel.example" {
		t.Errorf("signals = %+v", d.Signals)
	}
	if l := get[incidentDetail](f, "incidents/1"); l.Kind != "list" || len(l.Signals) != 0 {
		t.Errorf("list incident = %+v", l)
	}

	explanation := func() string {
		t.Helper()
		return string(get[map[string]json.RawMessage](f, "incidents/3")["explanation"])
	}
	if got := explanation(); got != "null" {
		t.Errorf("explanation = %s, want null", got)
	}
	f.ok(f.tracker.SetExplanation(t.Context(), 3, "Could be a tunnel."))
	if got := explanation(); got != `"Could be a tunnel."` {
		t.Errorf("explanation = %s", got)
	}

	rec := f.call("POST", "incidents/3/allow", "", 409)
	if got := parse[struct{ Error string }](t, rec).Error; got != incident.ErrNoIndicator.Error() {
		t.Errorf("error = %q", got)
	}
	if got := get[rulesBody](f, "rules").Allow; len(got) != 0 {
		t.Errorf("allow = %v", got)
	}

	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO signal (device_id, kind, subject, state, first_seen, last_seen, incident_id)
		SELECT 2, 'beacon', i || '.example', 'escalated', 1, 1, 3 FROM n`, maxIncidentSignals)
	if d := get[incidentDetail](f, "incidents/3"); len(d.Signals) != maxIncidentSignals || d.Signals[0].ID != 3 {
		t.Errorf("%d signals, want the latest %d", len(d.Signals), maxIncidentSignals)
	}
}

func TestOverview_behaviour(t *testing.T) {
	f := signedIn(t)
	f.serveList(filter.Threat, "bad.example")
	check := func(b overviewBody, names, behaviour checkBody) {
		t.Helper()
		if b.check("names") != names || b.check("behaviour") != behaviour {
			t.Errorf("checks = %+v, want %+v and %+v", b.Checks, names, behaviour)
		}
	}
	noNames := checkBody{"names", "ok", "Names: no lookup of a known threat"}

	f.exec(`INSERT INTO device (id, name, first_seen, last_seen, learned_at) VALUES (1, 'laptop', ?1, ?1, NULL),
		(2, 'camera', ?1, ?1, ?1), (3, 'tv', ?1, ?1, ?1), (4, 'gone', ?2, ?2, ?2)`, at(time.Hour), at(8*24*time.Hour))
	b := f.wantOverview("calm")
	check(b, noNames, checkBody{"behaviour", "ok", "Behaviour: watching 2 devices, 1 still learning"})
	if b.LearningDevices != 1 || b.WatchedDevices != 2 || b.LatestSignal != nil {
		t.Errorf("learning %d, watched %d, latest %+v", b.LearningDevices, b.WatchedDevices, b.LatestSignal)
	}
	f.exec(`UPDATE device SET learned_at = ? WHERE id = 1`, at(0))
	check(f.wantOverview("calm"), noNames, checkBody{"behaviour", "ok", "Behaviour: watching 3 devices"})

	// Lost events are a reason of their own; every state above degraded keeps it.
	const lost = "Behaviour events were lost in the last hour"
	for n := uint64(0); n == 0; n, _ = f.engine.Dropped() { // nothing reads the queue
		f.engine.Record(event.Event{Result: event.Allowed})
	}
	f.wantOverview("degraded", lost)

	f.exec(`INSERT INTO signal (id, device_id, kind, subject, state, first_seen, last_seen, counted_at) VALUES
		(1, 2, 'beacon', 'a.example', 'open', 1, ?1, 1), (2, 2, 'beacon', 'b.example', 'open', 1, ?2, 1),
		(3, 3, 'beacon', 'c.example', 'dismissed', 1, ?3, 1)`, at(time.Hour), at(time.Minute), at(0))
	b = f.wantOverview("notice", lost)
	check(b, noNames, checkBody{"behaviour", "warn", "Behaviour: 2 signals on 1 device"})
	if b.OpenSignalCount != 2 || b.SignalDeviceCount != 1 || b.LatestSignal == nil || b.LatestSignal.ID != 2 {
		t.Errorf("%d signals on %d devices, latest %+v", b.OpenSignalCount, b.SignalDeviceCount, b.LatestSignal)
	}

	const open = `INSERT INTO incident (device_id, kind, indicator, class, state, count, first_seen, last_seen)
		VALUES (?, ?, ?, 'threat', 'open', 1, 1, 1)`
	f.exec(open, 2, "behaviour", "behaviour")
	b = f.wantOverview("alarm", lost)
	check(b, noNames, checkBody{"behaviour", "bad", "Behaviour: 1 device shows several signals"})
	if len(b.OpenIncidents) != 1 || b.OpenIncidents[0].Kind != "behaviour" || b.OpenIncidentCount != 1 {
		t.Errorf("open incidents = %+v", b.OpenIncidents)
	}

	f.exec(open, 3, "behaviour", "behaviour")
	f.exec(open, 3, "list", "bad.example")
	b = f.wantOverview("alarm", lost)
	check(b, checkBody{"names", "bad", "Names: 1 open incident on 1 device"},
		checkBody{"behaviour", "bad", "Behaviour: 2 devices show several signals"})
	if b.OpenIncidentCount != 3 || b.OpenDeviceCount != 2 {
		t.Errorf("%d open incidents on %d devices", b.OpenIncidentCount, b.OpenDeviceCount)
	}
}

func TestOverview_signalsThatDoNotCount(t *testing.T) {
	f := signedIn(t)
	f.serveList(filter.Threat, "bad.example")
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen, learned_at) VALUES (1, 'tv', ?1, ?1, ?1)`, at(0))
	f.exec(`INSERT INTO signal (id, device_id, kind, subject, state, first_seen, last_seen, counted_at, damped) VALUES
		(1, 1, 'beacon', 'a.example', 'open', 1, 1, 1, 0), (2, 1, 'beacon', 'b.example', 'open', 1, 2, 1, 1),
		(3, 1, 'beacon', 'c.example', 'open', 1, 3, NULL, 0), (4, 1, 'beacon', 'd.example', 'dismissed', 1, 4, 1, 1)`)
	want := func(state string, open, damped int, text string) overviewBody {
		t.Helper()
		b := f.wantOverview(state)
		if b.OpenSignalCount != open || b.SignalDeviceCount != open || b.DampedSignalCount != damped ||
			b.check("behaviour").Text != text {
			t.Errorf("%d signals on %d devices, %d damped, %q, want %d, %d and %q", b.OpenSignalCount,
				b.SignalDeviceCount, b.DampedSignalCount, b.check("behaviour").Text, open, damped, text)
		}
		return b
	}
	b := want("notice", 1, 1, "Behaviour: 1 signal on 1 device, 1 rated likely harmless")
	if b.LatestSignal == nil || b.LatestSignal.ID != 1 {
		t.Errorf("latest = %+v, want the one that counts", b.LatestSignal)
	}
	f.call("POST", "signals/1/dismiss", "", 204)
	b = want("calm", 0, 1, "Behaviour: watching 1 device, 1 signal rated likely harmless")
	if b.LatestSignal != nil {
		t.Errorf("latest = %+v, want none", b.LatestSignal)
	}
}

func TestOverview_summary(t *testing.T) {
	f := signedIn(t)
	f.exec(`INSERT INTO summary (week, facts, text, created_at) VALUES
		(20260216, '{"queries":7,"adBlocked":2,"dampedSignals":1}', 'A quiet week.', 2), (20260209, '{}', 'Old.', 1)`)
	want := summaryBody{
		Week: "2026-02-16", Text: "A quiet week.",
		Facts: behaviour.SummaryFacts{Queries: 7, AdBlocked: 2, DampedSignals: 1},
	}
	if got := get[overviewBody](f, "overview").Summary; got == nil || *got != want {
		t.Errorf("summary = %+v, want %+v", got, want)
	}
}

// The UI tells "nothing" by null.
func TestOverview_nulls(t *testing.T) {
	f := signedIn(t)
	b := get[map[string]json.RawMessage](f, "overview")
	for _, k := range []string{"latestSignal", "summary"} {
		if got := string(b[k]); got != "null" {
			t.Errorf("%s = %s, want null", k, got)
		}
	}
}

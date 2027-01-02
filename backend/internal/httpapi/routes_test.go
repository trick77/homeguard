package httpapi

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/filter"
)

func TestIncidents(t *testing.T) {
	f := signedIn(t)
	f.household()
	ids := func(state string) []int64 {
		t.Helper()
		out := []int64{}
		for _, i := range get[incidentsBody](f, "incidents"+state).Incidents {
			out = append(out, i.ID)
		}
		return out
	}
	for state, want := range map[string][]int64{
		"": {1}, "?state=open": {1}, "?state=resolved": {2}, "?state=all": {1, 2},
	} {
		if got := ids(state); !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", state, got, want)
		}
	}

	f.exec(`INSERT INTO channel (id, name, url_enc) VALUES (1, 'phone', x'00')`)
	f.exec(`INSERT INTO delivery (incident_id, kind, channel_id, title, body, state, attempts, created_at, next_at,
		sent_at, error) VALUES (1, 'incident', 1, '', '', 'sent', 1, 1, 1, ?, ''),
		(1, 'incident', 1, '', '', 'pending', 2, 1, 1, NULL, 'no route')`, at(time.Minute))
	f.query(3*time.Minute, 1, "www.bad.example", "threat_blocked", "bad.example", 5)
	f.query(2*time.Minute, 1, "bad.example", "allowed", "", nil)
	f.query(time.Minute, 1, "other.example", "allowed", "", nil)
	f.query(time.Minute, 2, "bad.example", "threat_blocked", "bad.example", 5)

	d := get[incidentDetail](f, "incidents/1")
	ls := get[listsBody](f, "lists").Lists
	name := ls[slices.IndexFunc(ls, func(l listBody) bool { return l.ID == 5 })].Name
	if d.DeviceName != "laptop" || d.DeviceIP != "192.168.1.10" || d.Indicator != "bad.example" || d.ListName != name ||
		d.Class != "threat" || d.State != "open" || d.Count != 3 || !d.Muted || !d.LastSeen.Equal(t0.Add(-time.Minute)) {
		t.Errorf("incident = %+v", d.incidentBody)
	}
	if len(d.Lookups) != 2 || d.Lookups[0].Name != "bad.example" || d.Lookups[1].Name != "www.bad.example" ||
		d.Lookups[1].Qtype != "A" || d.Lookups[1].Result != "threat_blocked" {
		t.Errorf("lookups = %+v", d.Lookups)
	}
	if len(d.Deliveries) != 2 || d.Deliveries[0] != (deliveryBody{"phone", "pending", 2, "no route", nil}) ||
		d.Deliveries[1].At == nil {
		t.Errorf("deliveries = %+v", d.Deliveries)
	}
	if gone := get[incidentDetail](f, "incidents/2"); gone.ListName != "" || gone.ListID != 999 {
		t.Errorf("incident of a removed list = %+v", gone.incidentBody)
	}

	f.call("POST", "incidents/1/resolve", "", 204)
	if got := ids(""); len(got) != 0 {
		t.Errorf("open after resolve: %v", got)
	}
}

func TestIncident_reportedWithOthers(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.exec(`INSERT INTO incident (id, device_id, indicator, class, state, count, first_seen, last_seen, notified_at,
			notified_with, held) VALUES
		(11, 1, 'newest.example', 'threat', 'open', 1, 1, 1, 20, NULL, 0),
		(12, 1, 'bundled.example', 'threat', 'open', 1, 1, 1, 20, 11, 0),
		(13, 1, 'held.example', 'threat', 'open', 1, 1, 1, NULL, NULL, 1),
		(14, 1, 'closed.example', 'threat', 'resolved', 1, 1, 1, NULL, NULL, 1)`)
	f.exec(`INSERT INTO channel (id, name, url_enc) VALUES (1, 'phone', x'00'), (2, 'mail', x'00')`)
	f.exec(`INSERT INTO delivery (incident_id, kind, channel_id, title, body, state, created_at, next_at) VALUES
		(11, 'incident', 1, '', '', 'failed', 10, 10), (12, 'incident', 1, '', '', 'failed', 5, 5),
		(11, 'incident', 1, '', '', 'sent', 20, 20), (11, 'incident', 2, '', '', 'pending', 20, 20)`)
	for id, want := range map[int]struct {
		held, bundled bool
		deliveries    string
	}{
		11: {false, false, "mail pending, phone sent, phone failed"},
		12: {false, true, "mail pending, phone sent, phone failed"}, // the failed one is its own
		13: {true, false, ""},
		14: {false, false, ""}, // closed before its message went out: it waits for none
	} {
		d := get[incidentAnswer](f, fmt.Sprintf("incidents/%d", id))
		ds := []string{}
		for _, x := range d.Deliveries {
			ds = append(ds, x.Channel+" "+x.State)
		}
		if got := strings.Join(ds, ", "); d.Held != want.held || d.Bundled != want.bundled || got != want.deliveries {
			t.Errorf("incident %d: held %v, bundled %v, deliveries %q, want %+v", id, d.Held, d.Bundled, got, want)
		}
	}
}

func TestIncidents_passed(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals() // a behaviour incident too
	f.exec(`UPDATE incident SET passed_at = 1 WHERE id = 1`)
	want := map[int64]bool{1: true, 2: false, 3: false}
	is := get[incidentsBody](f, "incidents?state=all").Incidents
	if len(is) != len(want) {
		t.Errorf("%d incidents, want %d", len(is), len(want))
	}
	for _, i := range is {
		if i.Passed != want[i.ID] {
			t.Errorf("incident %d: passed = %v", i.ID, i.Passed)
		}
	}
	if !get[incidentDetail](f, "incidents/1").Passed {
		t.Error("the detail does not say so")
	}
}

func TestIncidents_origin(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.exec(`UPDATE incident SET origin = 'lookback', asked_at = ? WHERE id = 2`, at(time.Hour))
	check := func(where string, i incidentBody) {
		t.Helper()
		switch i.ID {
		case 1:
			if i.Origin != "" || i.AskedAt != nil {
				t.Errorf("%s: %+v", where, i)
			}
		case 2:
			if i.Origin != "lookback" || i.AskedAt == nil || !i.AskedAt.Equal(t0.Add(-time.Hour)) {
				t.Errorf("%s: %+v", where, i)
			}
		}
	}
	is := get[incidentsBody](f, "incidents?state=all").Incidents
	if len(is) != 2 {
		t.Fatalf("%d incidents", len(is))
	}
	for _, i := range is {
		check("list", i)
	}
	check("detail", get[incidentDetail](f, "incidents/1").incidentBody)
	check("detail", get[incidentDetail](f, "incidents/2").incidentBody)
	open := get[overviewBody](f, "overview").OpenIncidents
	if len(open) != 1 {
		t.Fatalf("%d open incidents", len(open))
	}
	check("overview", open[0])
}

func TestIncident_lookupsBeforeItWasListed(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.exec(`UPDATE incident SET indicator = 'my_old.example' WHERE id = 2`)
	for i, name := range []string{
		"my_old.example", "cdn.my_old.example", "notmy_old.example", "cdn.my-old.example", "my_old.example.net",
	} {
		f.query(time.Duration(i+1)*time.Minute, 1, name, "allowed", "", nil)
	}
	f.query(time.Minute, 2, "cdn.my_old.example", "allowed", "", nil)
	want := func(names ...string) {
		t.Helper()
		var got []string
		for _, l := range get[incidentDetail](f, "incidents/2").Lookups {
			got = append(got, l.Name)
		}
		if !slices.Equal(got, names) {
			t.Errorf("lookups = %v, want %v", got, names)
		}
	}
	want("my_old.example")
	f.exec(`UPDATE incident SET origin = 'lookback', asked_at = 1 WHERE id = 2`)
	want("cdn.my_old.example", "my_old.example") // by id, the one written last first
}

// A name that is its own rule is found by both, and counts once.
func TestIncident_latestLookups(t *testing.T) {
	f := signedIn(t)
	f.household()
	var want []string
	for i := range maxLookups + 15 {
		name, rule := "bad.example", "bad.example"
		switch i % 3 {
		case 1:
			rule = ""
		case 2:
			name = "www.bad.example"
		}
		f.query(time.Duration(i)*time.Second, 1, name, "threat_blocked", rule, 5)
		want = append(want, fmt.Sprint(at(time.Duration(i)*time.Second), name))
	}
	slices.Reverse(want)
	var got []string
	for _, l := range get[incidentDetail](f, "incidents/1").Lookups {
		got = append(got, fmt.Sprint(l.TS.UnixMilli(), l.Name))
	}
	if !slices.Equal(got, want[:maxLookups]) {
		t.Errorf("lookups = %v, want %v", got, want[:maxLookups])
	}
}

func TestIncidents_countsThoseCutOff(t *testing.T) {
	f := signedIn(t)
	f.household()
	const more = maxIncidents + 4
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen)
		SELECT 1 + i % 2, i || '.example', 'threat', 'open', 1, 1, 1 FROM n`, more)
	for state, want := range map[string]incidentsCount{
		"open": {maxIncidents, more + 1}, "all": {maxIncidents, more + 2}, "resolved": {1, 1},
	} {
		b := get[incidentsBody](f, "incidents?state="+state)
		if got := (incidentsCount{len(b.Incidents), b.Total}); got != want {
			t.Errorf("%s = %+v, want %+v", state, got, want)
		}
	}
	o := get[overviewBody](f, "overview")
	if len(o.OpenIncidents) != overviewIncidents || o.OpenIncidentCount != more+1 || o.OpenDeviceCount != 2 {
		t.Errorf("overview lists %d, counts %d on %d devices", len(o.OpenIncidents), o.OpenIncidentCount, o.OpenDeviceCount)
	}
}

type incidentsCount struct{ listed, total int }

// sortedDevices has names that sort differently with and without case, and one device without a name.
func (f *fixture) sortedDevices() {
	f.t.Helper()
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (1, 'Beta', 1, 1), (2, 'alpha', 1, 1), (3, '', 1, 1)`)
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('192.168.1.30', 3, 1), ('192.168.1.10', 1, 1)`)
}

func TestIncidents_sort(t *testing.T) {
	f := signedIn(t)
	f.sortedDevices()
	f.exec(`INSERT INTO list (id, name, content, class) VALUES (101, 'Beta', '', 'threat'), (102, 'alpha', '', 'threat')`)
	f.exec(`INSERT INTO incident (id, device_id, kind, indicator, list_id, class, state, count, first_seen, last_seen) VALUES
		(1, 1, 'list', 'B.example', 101, 'threat', 'open', 5, 10, 50),
		(2, 2, 'list', 'a.example', 102, 'threat', 'open', 2, 30, 30),
		(3, 3, 'behaviour', 'behaviour', NULL, 'threat', 'open', 5, 20, 30),
		(4, 1, 'list', 'c.example', 999, 'threat', 'open', 1, 20, 20),
		(5, 2, 'list', 'd.example', 998, 'threat', 'open', 2, 5, 10),
		(6, 2, 'list', 'e.example', 102, 'threat', 'resolved', 9, 99, 99)`)
	want := func(params string, want ...int64) {
		t.Helper()
		got := []int64{}
		for _, i := range get[incidentsBody](f, "incidents"+params).Incidents {
			got = append(got, i.ID)
		}
		if !slices.Equal(got, want) {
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
	want("?sort=name", 2, 1, 4, 5, 3) // behaviour is last both ways
	want("?sort=name&dir=desc", 5, 4, 1, 2, 3)
	want("?sort=list", 2, 1, 3, 4, 5) // those without a list's name are last both ways
	want("?sort=list&dir=desc", 1, 2, 3, 4, 5)
	want("?sort=list&state=resolved", 6)
	for _, params := range []string{"?sort=state", "?sort=i.count", "?dir=up", "?sort=count&dir=DESC"} {
		f.call("GET", "incidents"+params, "", 400)
	}

	f.exec(`DELETE FROM list`)
	want("?sort=list", 1, 3, 2, 4, 5)
	want("?sort=list&dir=desc", 1, 3, 2, 4, 5)
}

func TestIncidents_sortsBeforeTheCut(t *testing.T) {
	f := signedIn(t)
	f.sortedDevices()
	const all = maxIncidents + 4
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
		INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen)
		SELECT 1, i || '.example', 'threat', 'open', ?1 + 1 - i, 1, i FROM n`, all) // the older, the higher the count
	b := get[incidentsBody](f, "incidents?sort=count&dir=desc")
	if len(b.Incidents) != maxIncidents || b.Total != all {
		t.Fatalf("%d of %d, want %d of %d", len(b.Incidents), b.Total, maxIncidents, all)
	}
	for n, i := range b.Incidents {
		if int(i.Count) != all-n {
			t.Fatalf("count %d at %d, want %d", i.Count, n, all-n)
		}
	}
}

func TestIncidentAllow(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.serveList(filter.Threat, "bad.example")
	f.call("POST", "incidents/1/allow", "", 204)
	if f.filter.Match(filter.DefaultPolicy, "bad.example").Blocked {
		t.Error("still blocked")
	}
	if got := get[rulesBody](f, "rules").Allow; !slices.Equal(got, []string{"bad.example"}) {
		t.Errorf("allow = %v", got)
	}
	if got := get[incidentsBody](f, "incidents").Incidents; len(got) != 0 {
		t.Errorf("still open: %+v", got)
	}
}

func TestAllowRuleClosesIncident(t *testing.T) {
	for _, tc := range []struct {
		path, action string
		open         int
	}{
		{"rules/Bad.example.", "allow", 0},
		{"policies/1/rules/bad.example", "allow", 0}, // the laptop's
		{"policies/2/rules/bad.example", "allow", 1},
		{"rules/bad.example", "block", 1},
	} {
		t.Run(tc.path+" "+tc.action, func(t *testing.T) {
			f := signedIn(t)
			f.household()
			f.exec(`INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
			f.call("PUT", tc.path, `{"action":"`+tc.action+`"}`, 204)
			if got := get[incidentsBody](f, "incidents").Incidents; len(got) != tc.open {
				t.Errorf("%d open, want %d", len(got), tc.open)
			}
		})
	}
}

func TestAllowCorrectsStatistics(t *testing.T) {
	for _, tc := range []struct{ method, path, body string }{
		{"PUT", "rules/bad.example", `{"action":"allow"}`},
		{"POST", "incidents/1/allow", ""},
	} {
		t.Run(tc.path, func(t *testing.T) {
			f := signedIn(t)
			f.household()
			f.query(time.Minute, 1, "www.bad.example", "threat_blocked", "bad.example", 5)
			f.query(time.Minute, 1, "other.example", "threat_blocked", "other.example", 5)
			if got := get[statisticsBody](f, "statistics").TopBlocked; len(got) != 2 {
				t.Fatalf("top blocked = %+v, want both", got)
			}
			f.syncLog = func() { f.query(time.Minute, 1, "late.bad.example", "threat_blocked", "bad.example", 5) }
			f.call(tc.method, tc.path, tc.body, 204)
			// At once, although the top lists are kept for a while.
			if got := get[statisticsBody](f, "statistics").TopBlocked; len(got) != 1 || got[0].Name != "other.example" {
				t.Errorf("top blocked = %+v, want other.example alone", got)
			}
		})
	}
}

func TestQueries_paging(t *testing.T) {
	f := signedIn(t)
	f.household()
	const n = 2*queriesPerPage + 1
	for i := range n {
		f.query(time.Minute, 1, fmt.Sprintf("n%d.example", i), "allowed", "", nil)
	}
	var names []string
	path := "queries"
	for page := 0; ; page++ {
		b := get[queriesBody](f, path)
		for _, q := range b.Queries {
			names = append(names, q.Name)
		}
		if b.Next == nil {
			if page != 2 {
				t.Errorf("%d pages, want 3", page+1)
			}
			break
		}
		if len(b.Queries) != queriesPerPage || page > 2 {
			t.Fatalf("page %d has %d", page, len(b.Queries))
		}
		path = "queries?before=" + *b.Next
	}
	if len(names) != n || names[0] != "n200.example" || names[n-1] != "n0.example" {
		t.Errorf("%d names, %q to %q", len(names), names[0], names[len(names)-1])
	}
	// A last page that is just full has no next one.
	if b := get[queriesBody](f, "queries?before=101"); len(b.Queries) != queriesPerPage || b.Next != nil {
		t.Errorf("%d queries, next %v", len(b.Queries), b.Next)
	}
}

func TestQueries_filters(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.query(time.Minute, 1, "a_b.example", "allowed", "", nil)
	f.query(time.Minute, 1, "axb.example", "blocked", "axb.example", 1)
	f.query(time.Minute, 2, "bad.example", "threat_blocked", "bad.example", 5)
	f.query(time.Minute, nil, `we%ird\.example`, "allowed", "", 999)
	f.exec(`UPDATE query SET qtype = 65400, rcode = 3, cached = 1, answer_ip = '192.0.2.9' WHERE id = 1`)

	for params, want := range map[string][]int64{
		"": {4, 3, 2, 1}, "?result=blocked": {2}, "?device=1": {2, 1}, "?q=B.EX": {2, 1}, "?q=a_b": {1},
		"?q=%25": {4}, "?q=%5C": {4}, "?q=+bad+": {3}, "?device=1&result=allowed&q=example": {1}, "?q=nothing": nil,
		"?before=3&device=1": {2, 1},
	} {
		var got []int64
		for _, q := range get[queriesBody](f, "queries"+params).Queries {
			got = append(got, q.ID)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", params, got, want)
		}
	}

	qs := get[queriesBody](f, "queries").Queries
	want := queryBody{
		ID: 1, TS: t0.Add(-time.Minute), DeviceID: 1, DeviceName: "laptop", ClientIP: "192.168.1.10", Name: "a_b.example",
		Qtype: "TYPE65400", Result: "allowed", Cached: true, Rcode: "NXDOMAIN", AnswerIP: "192.0.2.9", DurationMS: 12,
		Policy: filter.DefaultPolicy,
	}
	if qs[3] != want {
		t.Errorf("query = %+v, want %+v", qs[3], want)
	}
	first := get[listsBody](f, "lists").Lists[0].Name
	if qs[2].List != first || qs[2].Qtype != "A" || qs[2].Rcode != "NOERROR" {
		t.Errorf("query = %+v, want list %q", qs[2], first)
	}
	if qs[0].List != "" || qs[0].DeviceID != 0 {
		t.Errorf("query of an unknown device and list = %+v", qs[0])
	}
}

func TestDevices(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (3, 'gone', ?1, ?1), (4, 'infected', ?1, ?1)`,
		at(8*24*time.Hour))
	f.exec(`INSERT INTO incident (device_id, indicator, class, state, count, first_seen, last_seen)
		VALUES (4, 'x.example', 'threat', 'open', 1, 1, 1)`)
	ds := get[devicesBody](f, "devices").Devices
	if len(ds) != 3 || ds[0].ID != 1 || ds[1].ID != 2 || ds[2].ID != 4 {
		t.Fatalf("devices = %+v", ds)
	}
	d := ds[0]
	if d.MAC != "02:00:00:00:00:01" || !slices.Equal(d.Addresses, []string{"192.168.1.10", "2001:db8::10"}) ||
		d.Queries != 20 || d.Blocked != 3 || d.OpenIncidents != 1 || !d.LastSeen.Equal(t0.Add(-time.Minute)) ||
		d.MutedUntil == nil || !d.MutedUntil.Equal(t0.Add(time.Hour)) {
		t.Errorf("laptop = %+v", d)
	}
	if ds[1].MAC != "" || ds[1].MutedUntil != nil {
		t.Errorf("no MAC, muted in the past: %+v", ds[1])
	}
	if ds[2].Addresses == nil {
		t.Error("no addresses is null, want []")
	}

	f.call("POST", "devices/2/mute", `{"hours":720}`, 204)
	f.call("POST", "devices/1/mute", `{"hours":0}`, 204)
	ds = get[devicesBody](f, "devices").Devices
	if ds[0].MutedUntil != nil || ds[1].MutedUntil == nil || !ds[1].MutedUntil.Equal(t0.Add(720*time.Hour)) {
		t.Errorf("muted until %v and %v", ds[0].MutedUntil, ds[1].MutedUntil)
	}
}

func TestDevices_rename(t *testing.T) {
	f := signedIn(t)
	f.household()
	want := func(name string, owner bool, auto string) {
		t.Helper()
		if d := get[devicesBody](f, "devices").Devices[0]; d.Name != name || d.NameOwner != owner || d.AutoName != auto {
			t.Errorf("name = %q, the owner's %v, automatic %q, want %q, %v, %q",
				d.Name, d.NameOwner, d.AutoName, name, owner, auto)
		}
	}
	want("laptop", false, "")
	f.call("PUT", "devices/1/name", `{"name":" Anna's laptop "}`, 204)
	want("Anna's laptop", true, "laptop")
	if d := get[incidentDetail](f, "incidents/1"); d.DeviceName != "Anna's laptop" {
		t.Errorf("the incident names %q", d.DeviceName)
	}
	for _, body := range []string{`{}`, `{"name":"a\u0000b"}`, fmt.Sprintf(`{"name":%q}`, strings.Repeat("x", 81))} {
		f.call("PUT", "devices/1/name", body, 400)
	}
	want("Anna's laptop", true, "laptop")
	f.call("PUT", "devices/1/name", `{"name":""}`, 204)
	want("laptop", false, "")
	f.call("PUT", "devices/99/name", `{"name":"x"}`, 404)
	f.call("PUT", "devices/x/name", `{"name":"x"}`, 404)
}

func TestDevices_remove(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.query(time.Minute, 1, "a.example", "allowed", "", nil)
	f.call("DELETE", "devices/1", "", 204)
	if ds := get[devicesBody](f, "devices").Devices; len(ds) != 1 || ds[0].ID != 2 {
		t.Errorf("devices = %+v", ds)
	}
	if is := get[incidentsBody](f, "incidents?state=all").Incidents; len(is) != 0 {
		t.Errorf("incidents = %+v", is)
	}
	if qs := get[queriesBody](f, "queries").Queries; len(qs) != 1 || qs[0].Name != "a.example" {
		t.Errorf("queries = %+v", qs)
	}
	f.call("DELETE", "devices/1", "", 404)
	f.call("DELETE", "devices/x", "", 404)
}

func TestLists_refresh(t *testing.T) {
	f := signedIn(t)
	own := parse[listBody](t, f.call("POST", "lists", `{"url":"https://own.example/x.txt","class":"nuisance"}`, 201))
	path := fmt.Sprintf("lists/%d", own.ID)
	f.call("POST", path+"/refresh", "", 204)
	f.call("PUT", path, `{"enabled":false}`, 204)
	f.call("POST", path+"/refresh", "", 400)
	f.call("POST", fmt.Sprintf("lists/%d/refresh", f.paste(filter.Nuisance, "a.example").ID), "", 400)
	f.call("POST", "lists/999/refresh", "", 404)
	f.call("POST", "lists/x/refresh", "", 404)
}

func TestLists(t *testing.T) {
	f := signedIn(t)
	built := get[listsBody](f, "lists").Lists
	if l := built[0]; l.CatalogID == nil || l.Name == "" || l.Description == "" || l.Enabled || l.UpdatedAt != nil {
		t.Errorf("catalogue list = %+v", l)
	}
	f.call("PUT", fmt.Sprintf("lists/%d", built[0].ID), `{"enabled":true}`, 204)
	if ls := f.filter.Lists(); len(ls) != 1 || ls[0].ID != built[0].ID {
		t.Errorf("filter has %+v", ls)
	}

	const body = `{"url":"https://me:pw@own.example/s3cret/x.txt?key=k3y","class":"threat"}`
	own := parse[listBody](t, f.call("POST", "lists", body, 201))
	if own.CatalogID != nil || own.URL != "https://own.example/…/x.txt" || own.Class != filter.Threat || !own.Enabled {
		t.Errorf("own list = %+v", own)
	}
	f.call("POST", "lists", body, 409)
	if ls := get[listsBody](f, "lists").Lists; len(ls) != len(built)+1 || !reflect.DeepEqual(ls[len(ls)-1], own) {
		t.Errorf("lists = %+v", ls)
	}
	f.call("DELETE", fmt.Sprintf("lists/%d", own.ID), "", 204)
	if n := len(get[listsBody](f, "lists").Lists); n != len(built) {
		t.Errorf("%d lists after removing, want %d", n, len(built))
	}
	for _, s := range []string{"s3cret", "k3y", "me:pw"} {
		if strings.Contains(f.bodies.String(), s) || strings.Contains(f.log.String(), s) {
			t.Errorf("%q got out", s)
		}
	}
}

func TestLists_own(t *testing.T) {
	f := signedIn(t)
	exceptions := parse[listBody](t, f.call("POST", "lists",
		`{"url":"https://own.example/ok.txt","class":"allow","name":"Exceptions"}`, 201))
	if exceptions.Class != filter.Allow || exceptions.Name != "Exceptions" || exceptions.Pasted || !exceptions.Enabled {
		t.Errorf("allow list = %+v", exceptions)
	}
	pasted := parse[listBody](t, f.call("POST", "lists", `{"content":"old.example\nads.example\n","class":"nuisance"}`, 201))
	if !pasted.Pasted || pasted.URL != "" || pasted.Rules != 2 || pasted.UpdatedAt == nil ||
		pasted.Name != fmt.Sprintf("Pasted list %d", pasted.ID) {
		t.Errorf("pasted list = %+v", pasted)
	}
	path := fmt.Sprintf("lists/%d", pasted.ID)
	content := func(want string) {
		t.Helper()
		if got := get[listContentBody](f, path+"/content").Content; got != want {
			t.Errorf("content = %q, want %q", got, want)
		}
	}
	content("old.example\nads.example")
	f.call("GET", fmt.Sprintf("lists/%d/content", exceptions.ID), "", 400)

	f.query(time.Minute, nil, "ads.example", "blocked", "ads.example", pasted.ID)
	f.query(time.Minute, nil, "x.example", "blocked", "x.example", exceptions.ID)
	names := func(want string) {
		t.Helper()
		qs := get[queriesBody](f, "queries").Queries
		if qs[0].List != "Exceptions" || qs[1].List != want {
			t.Errorf("queries of %q and %q, want Exceptions and %q", qs[0].List, qs[1].List, want)
		}
		if got := get[lookupBody](f, "lookup?domain=ads.example").Source; got != want {
			t.Errorf("source = %q, want %q", got, want)
		}
	}
	names(pasted.Name)
	f.call("PUT", path, `{"name":"Mine"}`, 204)
	names("Mine")

	f.call("PUT", path, `{"content":"new.example","name":""}`, 204)
	content("new.example")
	if f.filter.Match(filter.DefaultPolicy, "ads.example").Blocked || !f.filter.Match(filter.DefaultPolicy, "new.example").Blocked {
		t.Error("the filter does not have the new content")
	}
	f.call("PUT", path, `{"enabled":false,"name":"Off"}`, 204)
	ls := get[listsBody](f, "lists").Lists
	if l := ls[len(ls)-1]; l.ID != pasted.ID || l.Enabled || l.Name != "Off" || l.Rules != 1 {
		t.Errorf("list = %+v", l)
	}
	f.call("PUT", path, `{}`, 400)
	f.call("PUT", path, `{"content":""}`, 400)
	content("new.example")

	// As large as a list may be, every line break escaped.
	line := "a.example\\n"
	f.call("PUT", path, `{"content":"`+strings.Repeat(line, 209_000)+`"}`, 204)
}

func TestNotes(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.query(3*time.Minute, 1, "bad.example", "threat_blocked", "bad.example", 5)
	f.query(2*time.Minute, 1, "bad.example", "allowed", "bad.example", 5)
	f.query(time.Minute, 1, "bad.example", "allowed", "", nil)
	f.exec(`UPDATE query SET note = CASE id WHEN 2 THEN 'paused' ELSE 'rewritten' END WHERE id > 1`)
	want := []string{"rewritten", "paused", ""}
	var log, lookups []string
	for _, q := range get[queriesBody](f, "queries").Queries {
		log = append(log, q.Note)
	}
	for _, l := range get[incidentDetail](f, "incidents/1").Lookups {
		lookups = append(lookups, l.Note)
	}
	if !slices.Equal(log, want) || !slices.Equal(lookups, want) {
		t.Errorf("notes = %q in the log, %q in the incident, want %q", log, lookups, want)
	}
}

func TestRules(t *testing.T) {
	f := signedIn(t)
	want := func(allow, block []string) {
		t.Helper()
		if b := get[rulesBody](f, "rules"); !slices.Equal(b.Allow, allow) || !slices.Equal(b.Block, block) {
			t.Errorf("rules = %+v, want %q, %q", b, allow, block)
		}
	}
	f.call("PUT", "rules/Good.example", `{"action":"allow"}`, 204)
	f.call("PUT", "rules/both.example", `{"action":"block"}`, 204)
	f.call("PUT", "rules/bad.example.", `{"action":"block"}`, 204)
	want([]string{"good.example"}, []string{"bad.example", "both.example"})
	f.call("PUT", "rules/both.example", `{"action":"allow"}`, 204)
	want([]string{"both.example", "good.example"}, []string{"bad.example"})
	if !f.filter.Match(filter.DefaultPolicy, "bad.example").Blocked {
		t.Error("the filter does not know the rule")
	}
	// Seen as allowed it stays, and nothing goes unless it is said which one.
	f.call("DELETE", "rules/bad.example?action=allow", "", 204)
	f.call("DELETE", "rules/bad.example", "", 400)
	f.call("DELETE", "rules/bad.example?action=drop", "", 400)
	want([]string{"both.example", "good.example"}, []string{"bad.example"})
	for range 2 { // gone already the second time
		f.call("DELETE", "rules/bad.example?action=block", "", 204)
		want([]string{"both.example", "good.example"}, nil)
	}
	if f.filter.Match(filter.DefaultPolicy, "bad.example").Blocked {
		t.Error("the filter still has the rule")
	}

	// Never all of them at once: it would drop a rule written elsewhere meanwhile.
	if rec := f.do("PUT", "/api/v1/rules", `{"allow":[],"block":[]}`); rec.Code < 400 {
		t.Errorf("PUT rules = %d, want no such route", rec.Code)
	}
	want([]string{"both.example", "good.example"}, nil)
}

func TestChannels(t *testing.T) {
	f := signedIn(t)
	const url = "ntfy://alice:s3cretpass@ntfy.example/t0pic-name"
	c := parse[channelBody](t, f.call("POST", "channels", `{"name":"phone","url":"`+url+`"}`, 201))
	if c.Name != "phone" || c.Service != "ntfy" || !c.Enabled || c.LastResult != "" || c.LastAt != nil {
		t.Errorf("channel = %+v", c)
	}
	f.call("POST", "channels", `{"name":"phone","url":"`+url+`"}`, 409)

	path := fmt.Sprintf("channels/%d", c.ID)
	if b := parse[testBody](t, f.call("POST", path+"/test", "", 200)); !b.OK || b.Error != "" {
		t.Errorf("test = %+v", b)
	}
	f.sendErr = errors.New("cannot reach " + url)
	if b := parse[testBody](t, f.call("POST", path+"/test", "", 200)); b.OK || !strings.Contains(b.Error, "cannot reach") {
		t.Errorf("failed test = %+v", b)
	}
	f.call("PUT", path, `{"enabled":false}`, 204)
	cs := get[channelsBody](f, "channels").Channels
	if len(cs) != 1 || cs[0].Enabled || cs[0].LastResult != "failed" || cs[0].LastAt == nil || !cs[0].LastAt.Equal(t0) {
		t.Errorf("channels = %+v", cs)
	}
	f.call("DELETE", path, "", 204)
	if cs := get[channelsBody](f, "channels").Channels; len(cs) != 0 {
		t.Errorf("channels = %+v", cs)
	}
	for _, s := range []string{url, "s3cretpass", "t0pic-name"} {
		if strings.Contains(f.bodies.String(), s) || strings.Contains(f.log.String(), s) {
			t.Errorf("%q got out", s)
		}
	}
}

func TestLookup(t *testing.T) {
	f := signedIn(t)
	f.serveList(filter.Threat, "bad.example")
	f.call("PUT", "rules/good.example", `{"action":"allow"}`, 204)
	f.call("PUT", "rules/ads.example", `{"action":"block"}`, 204)
	f.call("POST", "rewrites", `{"domain":"*.ads.example","answer":"2001:db8::1"}`, 201)
	f.call("POST", "rewrites", `{"domain":"*.ads.example","answer":"192.0.2.1"}`, 201)
	f.call("POST", "rewrites", `{"domain":"to-bad.example","answer":"bad.example"}`, 201)
	f.call("POST", "rewrites", `{"domain":"to-own.example","answer":"ads.example"}`, 201)
	f.call("POST", "rewrites", `{"domain":"to-ok.example","answer":"ok.example"}`, 201)
	all, err := f.lists.Lists(t.Context())
	f.ok(err)
	source := all[len(all)-1].Name
	for name, want := range map[string]lookupBody{
		"to-bad.example": {
			Domain: "to-bad.example", Rewrite: []string{"bad.example"},
			RewriteTarget: &targetBody{Blocked: true, Rule: "bad.example", Source: source, Class: filter.Threat},
		},
		"to-own.example": {
			Domain: "to-own.example", Rewrite: []string{"ads.example"},
			RewriteTarget: &targetBody{Blocked: true, Rule: "ads.example", Source: "block"},
		},
		"to-ok.example": {
			Domain: "to-ok.example", Rewrite: []string{"ok.example"}, RewriteTarget: &targetBody{},
		},
		"X.Ads.example.": {
			Domain: "x.ads.example", Blocked: true, Rule: "ads.example", Source: "block",
			Rewrite: []string{"192.0.2.1", "2001:db8::1"},
		},
		"bad.example":  {Domain: "bad.example", Blocked: true, Rule: "bad.example", Source: source, Class: filter.Threat},
		"good.example": {Domain: "good.example", Rule: "good.example", Source: "allow"},
		"ok.example":   {Domain: "ok.example"},
	} {
		if want.Rewrite == nil {
			want.Rewrite = []string{}
		}
		if got := get[lookupBody](f, "lookup?domain="+name); !reflect.DeepEqual(got, want) {
			t.Errorf("lookup = %+v with target %+v, want %+v with %+v", got, got.RewriteTarget, want, want.RewriteTarget)
		}
	}
}

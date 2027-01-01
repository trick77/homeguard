package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/addrinfo"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/ownaddr"
	"github.com/trick77/homeguard/internal/store"
)

// serveList adds a list of class with one rule and runs the filter until it is loaded.
func (f *fixture) serveList(class filter.Class, rule string) int64 {
	f.t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(rule + "\n"))
	}))
	f.t.Cleanup(srv.Close)
	l, err := f.lists.Add(f.t.Context(), lists.NewList{URL: srv.URL + "/list.txt", Class: class})
	f.ok(err)
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.filter.Run(ctx) }()
	waittest.For(f.t, "the list to load", func() bool { return f.filter.Match(filter.DefaultPolicy, rule).Blocked })
	cancel()
	<-done
	return l.ID
}

func (f *fixture) wantOverview(state string, reasons ...string) overviewBody {
	f.t.Helper()
	b := get[overviewBody](f, "overview")
	if b.State != state || !slices.Equal(b.Reasons, reasons) {
		f.t.Errorf("overview = %s %q, want %s %q", b.State, b.Reasons, state, reasons)
	}
	return b
}

func (b overviewBody) check(id string) checkBody {
	i := slices.IndexFunc(b.Checks, func(c checkBody) bool { return c.ID == id })
	if i < 0 {
		return checkBody{}
	}
	return b.Checks[i]
}

func TestOverview_states(t *testing.T) {
	f := signedIn(t)
	b := f.wantOverview("degraded", "No threat list is switched on")
	want := []checkBody{
		{"blocking", "ok", "Blocking: on"},
		{"names", "ok", "Names: no lookup of a known threat"}, {"lists", "warn", "Lists: none switched on"},
		{"upstream", "ok", "Upstream: answering"}, {"rate_limit", "ok", "Rate limit: nobody slowed down"},
		{"behaviour", "ok", "Behaviour: no device seen yet"},
	}
	if !slices.Equal(b.Checks, want) || b.LastThreatAt != nil {
		t.Errorf("checks = %+v, last threat %v", b.Checks, b.LastThreatAt)
	}

	f.serveList(filter.Threat, "bad.example")
	b = f.wantOverview("calm")
	if b.Lists != (listCounts{Total: 1, Current: 1, Rules: 1}) ||
		b.check("lists") != (checkBody{"lists", "ok", "Lists: 1 of 1 up to date"}) {
		t.Errorf("lists = %+v, %+v", b.Lists, b.Checks)
	}

	f.dropped = 12
	if b = f.wantOverview("degraded", "Log entries were dropped in the last hour"); b.Dropped != 12 {
		t.Errorf("dropped = %d, want 12", b.Dropped)
	}
	f.dropped = 0
	f.wantOverview("calm")

	l, err := f.lists.Add(t.Context(), lists.NewList{URL: "https://never.example/x.txt", Class: filter.Threat})
	f.ok(err)
	never := "The threat list never.example/x.txt has never loaded"
	b = f.wantOverview("degraded", never)
	if b.Lists != (listCounts{Total: 2, Current: 1, Rules: 1}) {
		t.Errorf("lists = %+v", b.Lists)
	}

	f.household()
	b = f.wantOverview("alarm", never)
	if b.check("names") != (checkBody{"names", "bad", "Names: 1 open incident on 1 device"}) {
		t.Errorf("checks = %+v", b.Checks)
	}
	if len(b.OpenIncidents) != 1 || b.OpenIncidents[0].ID != 1 {
		t.Errorf("open incidents = %+v", b.OpenIncidents)
	}
	if b.LastThreatAt == nil || !b.LastThreatAt.Equal(t0.Add(-time.Minute)) {
		t.Errorf("last threat = %v", b.LastThreatAt)
	}

	f.call("POST", "incidents/1/resolve", "", 204)
	f.ok(f.lists.SetEnabled(t.Context(), l.ID, false))
	f.wantOverview("calm")
}

func TestOverview_countsBehaviourIncidentsApart(t *testing.T) {
	f := signedIn(t)
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (1, 'laptop', 1, 1), (2, 'tv', 1, 1)`)
	want := func(open, unusual int) {
		t.Helper()
		b := get[overviewBody](f, "overview")
		if b.OpenIncidentCount != open || b.OpenBehaviourIncidentCount != unusual {
			t.Errorf("%d open incidents, %d of behaviour, want %d and %d", b.OpenIncidentCount,
				b.OpenBehaviourIncidentCount, open, unusual)
		}
	}
	want(0, 0)
	f.exec(`INSERT INTO incident (device_id, kind, indicator, class, state, count, first_seen, last_seen) VALUES
		(1, 'list', 'bad.example', 'threat', 'open', 1, 1, 1), (1, 'behaviour', 'behaviour', 'threat', 'open', 1, 1, 1),
		(2, 'behaviour', 'behaviour', 'threat', 'open', 1, 1, 1), (2, 'behaviour', 'behaviour', 'threat', 'resolved', 1, 1, 1)`)
	want(3, 2)
	// More than the answer lists, and all of them newer.
	f.exec(`WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO incident (device_id, kind, indicator, class, state, count, first_seen, last_seen)
		SELECT 1, 'list', i || '.example', 'threat', 'open', 1, 2, 2 FROM n`, overviewIncidents)
	want(overviewIncidents+3, 2)
}

func TestOverview_droppedThreats(t *testing.T) {
	f := signedIn(t)
	f.serveList(filter.Threat, "bad.example")
	for n := uint64(0); n == 0; n, _ = f.tracker.Dropped() { // nothing reads the queue
		f.tracker.Record(event.Event{Result: event.ThreatBlocked})
	}
	f.now = t0.Add(time.Hour - time.Second)
	f.wantOverview("degraded", "Threats were dropped in the last hour, incidents may be missing")
	f.now = t0.Add(time.Hour)
	f.wantOverview("calm")
}

func TestOverview_upstream(t *testing.T) {
	f := signedIn(t)
	f.serveList(filter.Threat, "bad.example")
	check := func(want checkBody) {
		t.Helper()
		if got := get[overviewBody](f, "overview").check("upstream"); got != want {
			t.Errorf("check = %+v, want %+v", got, want)
		}
	}
	f.dns = dnsproxy.Stats{Failed: 40, FailedLately: 1, LastFailed: t0}
	f.wantOverview("degraded", "An upstream did not answer in the last 10 minutes")
	check(checkBody{"upstream", "warn", "Upstream: 1 query got no answer in the last 10 minutes"})
	f.dns.FailedLately = 3
	check(checkBody{"upstream", "warn", "Upstream: 3 queries got no answer in the last 10 minutes"})
	f.dns.FailedLately = 0
	f.wantOverview("calm")
	check(checkBody{"upstream", "ok", "Upstream: answering"})
}

func TestOverview_paused(t *testing.T) {
	f := signedIn(t)
	pause := func() { f.call("PUT", "pause", `{"minutes":5}`, 200) }
	pause()
	f.wantOverview("degraded", "No threat list is switched on")
	f.serveList(filter.Threat, "bad.example")
	b := f.wantOverview("paused")
	if b.PausedUntil == nil || !b.PausedUntil.Equal(t0.Add(5*time.Minute)) ||
		b.check("blocking") != (checkBody{"blocking", "warn", "Blocking: paused"}) {
		t.Errorf("until %v, checks %+v", b.PausedUntil, b.Checks)
	}
	f.household()
	f.signals()
	f.wantOverview("alarm")
	f.exec(`UPDATE incident SET state = 'resolved'`)
	f.wantOverview("notice")
	f.exec(`DELETE FROM signal`)
	f.wantOverview("paused")

	f.now = t0.Add(5 * time.Minute) // over by itself
	if b := f.wantOverview("calm"); b.PausedUntil != nil || b.check("blocking").State != "ok" {
		t.Errorf("until %v, checks %+v", b.PausedUntil, b.Checks)
	}
	pause()
	f.wantOverview("paused")
	f.call("DELETE", "pause", "", 200)
	f.wantOverview("calm")
}

func TestOverview_rateLimit(t *testing.T) {
	f := signedIn(t)
	f.serveList(filter.Threat, "bad.example")
	f.household()
	f.call("POST", "incidents/1/resolve", "", 204)
	for _, tc := range []struct {
		ip    string
		n     uint64
		state string
		text  string
	}{
		{"192.168.1.10", 12, "warn", "laptop was slowed down, 12 queries dropped in the last 10 minutes"},
		{"2001:db8::10", 1, "warn", "laptop was slowed down, 1 query dropped in the last 10 minutes"},
		{"192.168.1.20", 2, "warn", "192.168.1.20 was slowed down, 2 queries dropped in the last 10 minutes"}, // no name
		{"192.168.1.99", 2, "warn", "192.168.1.99 was slowed down, 2 queries dropped in the last 10 minutes"}, // no device
		{"192.168.1.10", 0, "ok", "nobody slowed down"},
	} {
		f.dns = dnsproxy.Stats{Limited: 40, LimitedLately: tc.n, LastLimited: netip.MustParseAddr(tc.ip), LastLimitedAt: t0}
		want := checkBody{"rate_limit", tc.state, "Rate limit: " + tc.text}
		state, reasons := "calm", []string{}
		if tc.n > 0 { // nobody looked at what was dropped
			state = "degraded"
			reasons = append(reasons, "The rate limit dropped "+countedQueries(tc.n)+" in the last 10 minutes, unseen")
		}
		if got := f.wantOverview(state, reasons...).check("rate_limit"); got != want {
			t.Errorf("check = %+v, want %+v", got, want)
		}
	}
}

func TestOverview_pastedAndAllowLists(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "lists", `{"content":"good.example","class":"allow"}`, 201)
	f.wantOverview("degraded", "No threat list is switched on")
	f.call("POST", "lists", `{"content":"bad.example","class":"threat"}`, 201)
	b := f.wantOverview("calm")
	if b.Lists != (listCounts{Total: 2, Current: 2, Rules: 2}) ||
		b.check("lists") != (checkBody{"lists", "ok", "Lists: 2 of 2 up to date"}) {
		t.Errorf("lists = %+v, %+v", b.Lists, b.Checks)
	}
}

func TestListsCheck(t *testing.T) {
	for _, tc := range []struct {
		counts listCounts
		want   checkBody
	}{
		{
			listCounts{Total: 3, Current: 2, Failed: 1},
			checkBody{"lists", "warn", "Lists: 2 of 3 up to date, 1 download failed"},
		},
		{listCounts{Total: 2, Failed: 2}, checkBody{"lists", "warn", "Lists: 0 of 2 up to date, 2 downloads failed"}},
	} {
		if got := listsCheck(tc.counts); got != tc.want {
			t.Errorf("%+v = %+v", tc.counts, got)
		}
	}
	if got := namesCheck(3, 2).Text; got != "Names: 3 open incidents on 2 devices" {
		t.Errorf("names = %q", got)
	}
}

func TestBehaviourCheck_learning(t *testing.T) {
	for _, tc := range []struct {
		watched, learning int
		want              string
	}{
		{0, 0, "Behaviour: no device seen yet"},
		{0, 1, "Behaviour: 1 device still learning"},
		{0, 3, "Behaviour: 3 devices still learning"},
		{1, 3, "Behaviour: watching 1 device, 3 still learning"},
		{2, 0, "Behaviour: watching 2 devices"},
	} {
		got := behaviourCheck(overviewBody{WatchedDevices: tc.watched, LearningDevices: tc.learning}, 0)
		if want := (checkBody{"behaviour", "ok", tc.want}); got != want {
			t.Errorf("%d watched, %d learning = %+v, want %+v", tc.watched, tc.learning, got, want)
		}
	}
}

func TestBehaviourCheck_damped(t *testing.T) {
	for _, tc := range []struct {
		body      overviewBody
		incidents int
		want      checkBody
	}{
		{
			overviewBody{OpenSignalCount: 2, SignalDeviceCount: 1, DampedSignalCount: 3}, 0,
			checkBody{"behaviour", "warn", "Behaviour: 2 signals on 1 device, 3 rated likely harmless"},
		},
		{
			overviewBody{WatchedDevices: 9, LearningDevices: 3, DampedSignalCount: 3}, 0,
			checkBody{
				"behaviour", "ok",
				"Behaviour: watching 9 devices, 3 still learning, 3 signals rated likely harmless",
			},
		},
		{
			overviewBody{DampedSignalCount: 1}, 2,
			checkBody{"behaviour", "bad", "Behaviour: 2 devices show several signals, 1 signal rated likely harmless"},
		},
	} {
		if got := behaviourCheck(tc.body, tc.incidents); got != tc.want {
			t.Errorf("check = %+v, want %+v", got, tc.want)
		}
	}
}

func TestOverview_numbers(t *testing.T) {
	f := signedIn(t)
	f.household()
	hour := t0.Truncate(time.Hour)
	f.exec(`INSERT INTO query_hour (hour, result, cached, count) VALUES
		(?1, 'allowed', 0, 10), (?1, 'allowed', 1, 5), (?1, 'blocked', 0, 3), (?1, 'blocked', 1, 1),
		(?2, 'threat_blocked', 0, 2), (?3, 'allowed', 0, 100)`,
		hour.UnixMilli(), hour.Add(-23*time.Hour).UnixMilli(), hour.Add(-24*time.Hour).UnixMilli())
	for range 3 {
		f.query(time.Minute, 1, "ads.example", "blocked", "ads.example", 1)
	}
	f.query(time.Hour, 2, "bad.example", "threat_blocked", "bad.example", 5)
	f.query(time.Hour, 2, "ok.example", "allowed", "", nil)
	f.query(time.Hour, nil, "ok.example", "allowed", "", nil)
	for range 9 {
		f.query(25*time.Hour, 2, "yesterday.example", "blocked", "x", 1)
	}

	b := get[overviewBody](f, "overview")
	// 23 hours and the four steps of the running one up to t0, half past.
	if len(b.Steps) != 23*6+4 || b.StepMinutes != 10 || !b.Steps[0].Start.Equal(hour.Add(-23*time.Hour)) ||
		!b.Steps[23*6+3].Start.Equal(t0) {
		t.Fatalf("steps of %d minutes = %+v", b.StepMinutes, b.Steps)
	}
	// Only the hours are counted, so theirs is spread.
	at := func(i int) time.Time { return b.Steps[0].Start.Add(time.Duration(i) * 10 * time.Minute) }
	want := []stepBody{
		{Start: at(138), Allowed: 4, Blocked: 1, Cached: 2, Estimated: true},
		{Start: at(139), Allowed: 4, Blocked: 1, Cached: 1, Estimated: true},
		{Start: at(140), Allowed: 4, Blocked: 1, Cached: 1, Estimated: true},
		{Start: at(141), Allowed: 3, Blocked: 1, Cached: 1, Estimated: true},
	}
	if got := b.Steps[138:]; !slices.Equal(got, want) {
		t.Errorf("last = %+v, want %+v", got, want)
	}
	if b.Steps[0].ThreatBlocked != 1 || b.Steps[1].ThreatBlocked != 1 || b.Steps[2] != (stepBody{Start: at(2)}) {
		t.Errorf("first = %+v", b.Steps[:3])
	}
	if b.Totals != (totalsBody{Queries: 21, Blocked: 4, ThreatBlocked: 2, Cached: 5}) {
		t.Errorf("totals = %+v", b.Totals)
	}
	busiest := []topDevice{{1, "laptop", "192.168.1.10", 3, 3}, {2, "", "192.168.1.20", 2, 1}}
	if !slices.Equal(b.TopDevices, busiest) {
		t.Errorf("top devices = %+v", b.TopDevices)
	}
	if want := []topBlocked{{"ads.example", "nuisance", 3}, {"bad.example", "threat", 1}}; !slices.Equal(b.TopBlocked, want) {
		t.Errorf("top blocked = %+v", b.TopBlocked)
	}
	if want := []upstreamBody{{"https://192.0.2.1", true}, {"192.0.2.2:53", false}}; !slices.Equal(b.Upstreams, want) {
		t.Errorf("upstreams = %+v", b.Upstreams)
	}
	if b.Version != "v1" || !b.StartedAt.Equal(t0.Add(-time.Hour)) {
		t.Errorf("version %q, started %v", b.Version, b.StartedAt)
	}
}

func TestOverview_steps(t *testing.T) {
	f := signedIn(t)
	hour := t0.Truncate(time.Hour)
	slot := func(at time.Time, kind string, n int) {
		f.exec(`INSERT INTO stat_slot (slot, kind, key, count) VALUES (?, ?, '', ?)`, at.UnixMilli(), kind, n)
	}
	slot(hour.Add(-24*time.Hour), store.SlotAllowed, 100) // before the first step, and no hour is spread any more
	slot(hour.Add(-23*time.Hour), store.SlotThreatBlocked, 2)
	slot(t0, store.SlotAllowed, 7)
	slot(t0, store.SlotAllowedCached, 3)
	slot(t0, store.SlotBlocked, 4)
	f.queryHour(0, 1000)
	check := func(steps int, last stepBody) overviewBody {
		t.Helper()
		b := get[overviewBody](f, "overview")
		if len(b.Steps) != steps || b.Steps[steps-1] != last {
			t.Errorf("%d steps, the last %+v, want %d, %+v", len(b.Steps), b.Steps[len(b.Steps)-1], steps, last)
		}
		return b
	}
	b := check(23*6+4, stepBody{Start: t0, Allowed: 7, Blocked: 4, Cached: 3})
	if b.Steps[0].ThreatBlocked != 2 || b.Steps[0].Estimated ||
		b.Totals != (totalsBody{Queries: 13, Blocked: 4, ThreatBlocked: 2, Cached: 3}) {
		t.Errorf("first = %+v, totals = %+v", b.Steps[0], b.Totals)
	}
	f.now = hour
	check(23*6+1, stepBody{Start: hour})
	f.now = hour.Add(time.Hour - time.Millisecond)
	check(24*6, stepBody{Start: hour.Add(50 * time.Minute)})
}

// An older one would pass for last week's.
func TestOverview_onlyLastWeeksSummary(t *testing.T) {
	f := signedIn(t)
	f.exec(`INSERT INTO summary (week, facts, text, created_at) VALUES (20260216, '{}', 'Quiet.', 1), (20251229, '{}', '', 1)`)
	for _, tc := range []struct {
		now  time.Time
		want string // "" for none
	}{
		{time.Date(2026, 2, 22, 23, 59, 0, 0, time.Local), ""}, // the week itself, its Sunday
		{time.Date(2026, 2, 23, 0, 0, 0, 0, time.Local), "2026-02-16"},
		{time.Date(2026, 3, 1, 23, 59, 0, 0, time.Local), "2026-02-16"},
		{time.Date(2026, 3, 2, 0, 0, 0, 0, time.Local), ""},
		{time.Date(2026, 1, 7, 12, 0, 0, 0, time.Local), "2025-12-29"},
	} {
		f.now = tc.now
		got := ""
		if s := get[overviewBody](f, "overview").Summary; s != nil {
			got = s.Week
		}
		if got != tc.want {
			t.Errorf("%v: summary of %q, want %q", tc.now, got, tc.want)
		}
	}
}

// Right after the start the chart has a bar and the lists next to it must have the query too.
func TestOverview_keepsNoEmptyTopLists(t *testing.T) {
	f := signedIn(t)
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (1, 'laptop', 1, 1)`)
	if b := get[overviewBody](f, "overview"); len(b.TopDevices) != 0 || len(b.TopBlocked) != 0 {
		t.Fatalf("top lists = %+v, %+v before the first query", b.TopDevices, b.TopBlocked)
	}
	f.query(0, 1, "ok.example", "allowed", "", nil)
	if b := get[overviewBody](f, "overview"); len(b.TopDevices) != 1 {
		t.Errorf("top devices = %+v, want the first query's", b.TopDevices)
	}
}

// The top lists add up a day's counters, so they are read once a minute; the rest is live.
func TestOverview_keepsTheTopListsAMinute(t *testing.T) {
	f := signedIn(t)
	f.household()
	want := func(devices, blocked int64) {
		t.Helper()
		b := get[overviewBody](f, "overview")
		if len(b.TopDevices) != 1 || b.TopDevices[0].Queries != devices ||
			len(b.TopBlocked) != 1 || b.TopBlocked[0].Count != blocked {
			t.Errorf("top lists = %+v, %+v, want %d queries, %d blocked", b.TopDevices, b.TopBlocked, devices, blocked)
		}
	}
	block := func() { f.query(time.Minute, 1, "ads.example", "blocked", "ads.example", 1) }
	block()
	want(1, 1)

	block()
	f.now = t0.Add(topsFor - time.Millisecond)
	want(1, 1)
	f.call("POST", "incidents/1/resolve", "", 204)
	if b := get[overviewBody](f, "overview"); len(b.OpenIncidents) != 0 {
		t.Errorf("open incidents = %+v, want the live ones", b.OpenIncidents)
	}

	f.now = t0.Add(topsFor)
	want(2, 2)
	block()
	f.now = t0.Add(-10 * time.Minute) // set back, within the hour: the same steps
	want(3, 3)
}

func TestOverview_publicAddress(t *testing.T) {
	f := signedIn(t)
	read := func() publicAddrBody { return get[overviewBody](f, "overview").PublicAddress }
	if b := read(); b.KeySet || b.Failing || b.Addresses == nil || len(b.Addresses) != 0 || b.CheckedAt != nil {
		t.Errorf("without a key: %+v", b)
	}
	f.ownAddr = ownaddr.State{KeySet: true, Addresses: []addrinfo.Info{
		{Address: "203.0.113.24", Threat: addrinfo.ThreatMalicious, FeedCount: 4, CheckedAt: t0},
		{Address: "2001:db8::1", Threat: addrinfo.ThreatClean, CheckedAt: t0.Add(-time.Hour)},
	}}
	b := read()
	if want := []ownAddressBody{
		{"203.0.113.24", addrinfo.ThreatMalicious, 4}, {"2001:db8::1", addrinfo.ThreatClean, 0},
	}; !b.KeySet || !slices.Equal(b.Addresses, want) || b.CheckedAt == nil || !b.CheckedAt.Equal(t0.Add(-time.Hour)) {
		t.Errorf("with both: %+v", b)
	}
	if b.Network != nil {
		t.Errorf("nobody looked into the network: %+v", b.Network)
	}

	f.household()
	f.ownAddr.Network = &addrinfo.Network{
		Prefix: "2001:db8::/56", CheckedAt: t0.Add(-2 * time.Hour), Looked: true, Count: 60,
		Listed: []addrinfo.ListedAddress{
			{Address: "2001:db8::1", Threat: addrinfo.ThreatMalicious, FeedCount: 1}, // has its own rating
			{Address: "2001:db8::10", Threat: addrinfo.ThreatMalicious, FeedCount: 2},
			{Address: "2001:db8::99", Threat: addrinfo.ThreatSuspicious, FeedCount: 1},
		},
	}
	b = read()
	if want := []listedAddressBody{
		{ownAddressBody{"2001:db8::10", addrinfo.ThreatMalicious, 2}, "laptop"},
		{ownAddressBody{"2001:db8::99", addrinfo.ThreatSuspicious, 1}, ""},
	}; b.Network == nil || b.Network.Prefix != "2001:db8::/56" || b.Network.Count != 59 ||
		!slices.Equal(b.Network.Listed, want) || !b.CheckedAt.Equal(t0.Add(-2*time.Hour)) {
		t.Errorf("with a network: %+v, checked %v", b.Network, b.CheckedAt)
	}
	// Rated clean on its own, but listed in the network: that must not get lost.
	if want := (ownAddressBody{"2001:db8::1", addrinfo.ThreatMalicious, 1}); b.Addresses[1] != want {
		t.Errorf("Homeguard's own: %+v, want %+v", b.Addresses[1], want)
	}
	f.ownAddr.Network, f.ownAddr.NetworkFailing = nil, true
	if b := read(); !b.NetworkFailing || b.Failing || len(b.Addresses) != 2 {
		t.Errorf("only the network fails: %+v", b)
	}

	f.ownAddr = ownaddr.State{KeySet: true, Failing: true}
	if b := read(); !b.Failing || len(b.Addresses) != 0 {
		t.Errorf("failing: %+v", b)
	}
}

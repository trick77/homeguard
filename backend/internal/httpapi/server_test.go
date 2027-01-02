package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/addrinfo"
	"github.com/trick77/homeguard/internal/asnet"
	"github.com/trick77/homeguard/internal/authn"
	"github.com/trick77/homeguard/internal/backup"
	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/detectiontest"
	"github.com/trick77/homeguard/internal/device"
	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/identify"
	"github.com/trick77/homeguard/internal/incident"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/llm"
	"github.com/trick77/homeguard/internal/logring"
	"github.com/trick77/homeguard/internal/ownaddr"
	"github.com/trick77/homeguard/internal/redirect"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/services"
	"github.com/trick77/homeguard/internal/silent"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/homeguard/internal/update"
)

// t0 is half past an hour.
var t0 = time.Date(2026, 3, 1, 12, 30, 0, 0, time.UTC)

// fixture is the whole API on a real database; only the clock and the sending of messages are fakes.
type fixture struct {
	t       *testing.T
	st      *store.Store
	filter  *filter.Filter
	lists   *lists.Manager
	devices *device.Devices
	visible map[netip.Addr]string // the neighbour table, empty unless a test fills it
	tracker *incident.Tracker
	engine  *behaviour.Engine // never runs: what a test records stays queued
	h       http.Handler
	session *http.Cookie
	bearer  string // the Authorization header of every call, "" for none
	log     *bytes.Buffer
	logs    *logring.Ring // the same lines

	now       time.Time // t0 unless a test moves it
	dropped   uint64
	syncLog   func() // what the log still had to write; nil: nothing
	dns       dnsproxy.Stats
	activity  dnsproxy.Activity
	proxy     *countingProxy
	conf      []dnsconf.Settings // every one handed on
	model     llm.State          // answering unless a test changes it
	sendErr   error
	gateway   fakeGateway
	addresses *addrinfo.Service
	networks  *asnet.Service  // knows none until a test runs it
	dataDir   string          // of networks
	updates   *update.Checker // asks only in a test that runs it
	redirect  *redirect.Checker
	detection *detectiontest.Tester
	ownAddr   ownaddr.State
	bodies    bytes.Buffer // every answer so far

	identified  identify.Result
	identifyErr error
	identifyIPs []netip.Addr // it was last called with

	probeErr error                      // of a new upstream
	dnssec   map[string]dnsproxy.DNSSEC // by full address, probed at t0
}

// countingProxy is the DNS server without its listeners, and with cache in place of its own.
type countingProxy struct {
	*dnsproxy.Server
	cleared int
	cache   []dnsproxy.CacheEntry
	calls   []string // on cache
}

func (p *countingProxy) ClearCache() { p.cleared++; p.Server.ClearCache() }

func (p *countingProxy) SearchCache(text string, limit int) (matches int, entries []dnsproxy.CacheEntry) {
	p.calls = append(p.calls, "search "+text)
	for _, e := range p.cache {
		if !strings.Contains(e.Name, text) {
			continue
		}
		if matches++; matches <= limit {
			entries = append(entries, e)
		}
	}
	return matches, entries
}

func (p *countingProxy) RemoveCacheEntry(name string, qtype uint16) int {
	p.calls = append(p.calls, fmt.Sprintf("remove %s %d", name, qtype))
	return p.remove(func(e dnsproxy.CacheEntry) bool { return e.Name == name && e.Qtype == qtype })
}

func (p *countingProxy) RemoveCacheMatching(text string) int {
	p.calls = append(p.calls, "remove all "+text)
	return p.remove(func(e dnsproxy.CacheEntry) bool { return strings.Contains(e.Name, text) })
}

func (p *countingProxy) remove(match func(dnsproxy.CacheEntry) bool) int {
	before := len(p.cache)
	p.cache = slices.DeleteFunc(p.cache, match)
	return before - len(p.cache)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newTokenFixture(t, "")
}

// newTokenFixture is newFixture with an API token configured, "" for none.
func newTokenFixture(t *testing.T, apiToken string) *fixture {
	t.Helper()
	t.Parallel() // the sign-in's bcrypt takes a second each under -race
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{
		t: t, st: st, log: &bytes.Buffer{}, logs: logring.New(logring.Size), now: t0,
		model: llm.State{Status: llm.StatusOK, TextStatus: llm.StatusOK},
	}
	log := slog.New(logring.Wrap(slog.NewTextHandler(f.log, &slog.HandlerOptions{Level: slog.LevelDebug}), f.logs))
	now := func() time.Time { return f.now }
	f.filter = filter.New(filter.Options{
		Dir: t.TempDir(), Refresh: time.Hour, Client: http.DefaultClient, Log: slog.New(slog.DiscardHandler),
		OnUpdate: func(s filter.ListState) { f.lists.Updated(s) },
	})
	f.proxy = &countingProxy{Server: dnsproxy.New(dnsproxy.Options{
		Matcher: f.filter, Listed: f.filter.ListedIn, Log: log, Now: now,
	})}
	f.lists = lists.New(lists.Options{
		DB: st.DB, Filter: f.filter, Log: slog.New(slog.DiscardHandler), Now: now,
		OnSafeSearch: func(by map[int64]safesearch.Choice) { // as in cmd/homeguard
			out := map[int64]dnsproxy.SafeSearch{}
			for policy, c := range by {
				out[policy] = dnsproxy.SafeSearch{
					Redirect: safesearch.Redirects(c), Block: safesearch.Blocked(c), Search: c.Search,
				}
			}
			f.proxy.SetSafeSearch(out)
		},
		OnServices: func(by map[int64]services.Choice) { f.proxy.SetServices(by) },
		OnRoutes: func(rs []lists.Route) { // as in cmd/homeguard
			var out []dnsproxy.Route
			for _, r := range rs {
				p := dnsproxy.Route{ID: r.ID, Domains: r.Domains, Lists: r.Lists}
				for _, u := range r.Upstreams {
					p.Upstreams = append(p.Upstreams, u.Upstream)
				}
				out = append(out, p)
			}
			f.proxy.SetRoutes(out)
		},
		Probe: func(context.Context, dnsproxy.Upstream) error { return f.probeErr },
	})
	f.ok(f.lists.Start(t.Context()))
	f.devices = device.New(device.Options{
		DB: st.DB, Log: log, MAC: func(ip netip.Addr) (string, bool) { m, ok := f.visible[ip]; return m, ok },
	})
	tracker, err := incident.New(incident.Options{
		DB: st.DB, Log: log, Now: now, Key: bytes.Repeat([]byte{7}, 32),
		Device:       func(context.Context, netip.Addr, time.Time) (int64, error) { return 1, nil },
		Send:         func(context.Context, string, notify.Message) error { return f.sendErr },
		RulesChanged: func() { f.ok(f.lists.Reload(context.Background())) },
	})
	f.ok(err)
	f.tracker = tracker
	f.engine = behaviour.New(behaviour.Options{
		DB: st.DB, Log: log, Now: now, Buffer: 1, AllowFrozen: f.devices.AllowFrozen,
	})
	auth, err := authn.New(t.Context(), authn.Options{
		Store: st, Secret: strings.Repeat("s", 32), APIToken: apiToken, Log: log,
	})
	f.ok(err)
	var ups []dnsproxy.Upstream
	for _, s := range []string{"https://192.0.2.1/key/dns-query", "192.0.2.2"} {
		u, err := dnsproxy.ParseUpstream(s)
		f.ok(err)
		ups = append(ups, u)
	}
	conf := dnsconf.New(dnsconf.Options{
		DB: st.DB, Log: log, Now: now, CacheSize: 10_000, Upstreams: ups, OnUpstreams: f.proxy.SetUpstreams,
		Probe:      func(context.Context, dnsproxy.Upstream) error { return f.probeErr },
		OnSettings: func(s dnsconf.Settings) { f.conf = append(f.conf, s) },
		OnPause:    f.proxy.SetPause,
		OnRewrites: func(rs []dnsconf.Rewrite) {
			var out []dnsproxy.Rewrite
			for _, r := range rs {
				out = append(out, dnsproxy.Rewrite{Domain: r.Domain, Answer: r.Answer})
			}
			f.proxy.SetRewrites(out)
		},
	})
	f.ok(conf.Start(t.Context()))
	f.conf = nil // only what the test changes
	f.addresses, err = addrinfo.New(addrinfo.Options{
		DB: st.DB, Log: log, Now: now, Key: bytes.Repeat([]byte{8}, 32), URL: "https://gateway.example",
		HTTP: &http.Client{Transport: &f.gateway},
	})
	f.ok(err)
	f.updates = update.New(update.Options{
		DB: st.DB, Log: log, Version: "0.1.0", HTTP: &http.Client{Transport: newRelease{}},
	})
	f.dataDir = t.TempDir()
	f.networks = asnet.New(asnet.Options{Dir: f.dataDir, Log: log, HTTP: &http.Client{Transport: noNetworks{}}})
	f.redirect, f.detection = redirect.New(now), detectiontest.New(now)
	identities := identify.NewService(identify.Options{
		DB: st.DB, Log: log, Now: now, Still: f.devices.StillAt,
		Ask: func(_ context.Context, _ int64, ips []netip.Addr) (identify.Result, error) {
			f.identifyIPs = ips
			return f.identified, f.identifyErr
		},
	})
	f.h = New(Options{
		Log: log, Logs: f.logs, Dist: fstest.MapFS{"index.html": {Data: []byte("INDEX")}}, DB: st.DB, Auth: auth,
		Filter: f.filter, Lists: f.lists, Devices: f.devices, Incidents: tracker, Behaviour: f.engine,
		DNSConf: conf, Proxy: f.proxy, Silent: silent.New(silent.Options{DB: st.DB, Log: log, Now: now}),
		Backup: backup.New(backup.Options{
			DB: st.DB, Log: log, Lists: f.lists, DNSConf: conf, Devices: f.devices, Behaviour: f.engine,
			Incidents: tracker, Updates: f.updates, Identify: identities,
		}),
		DNSSEC: func(address string) (dnsproxy.DNSSEC, time.Time) {
			if s, ok := f.dnssec[address]; ok {
				return s, t0
			}
			return dnsproxy.DNSSECUnknown, time.Time{}
		},
		DNS: func() dnsproxy.Stats { return f.dns }, Activity: func() dnsproxy.Activity { return f.activity },
		Dropped: func() (uint64, time.Time) { return f.dropped, t0 },
		SyncLog: func(context.Context) error {
			if f.syncLog != nil {
				f.syncLog()
			}
			return nil
		},
		Model: func(context.Context) (llm.State, error) { return f.model, nil }, AddrInfo: f.addresses,
		OwnAddr:  func(context.Context) (ownaddr.State, error) { return f.ownAddr, nil },
		Identify: identities,
		Installer: update.NewInstaller(update.InstallOptions{
			Checker: f.updates, Database: filepath.Join(t.TempDir(), store.FileName), Script: "/nonexistent",
		}),
		Update: f.updates, Redirect: f.redirect, Detection: f.detection, Networks: f.networks,
		APIAccess: apiToken != "", Version: "v1", StartedAt: t0.Add(-time.Hour), Now: now,
	})
	return f
}

// signedIn is a fixture whose calls carry a session.
func signedIn(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	rec := f.call("POST", "auth/setup", `{"password":"correct horse"}`, http.StatusNoContent)
	f.session = rec.Result().Cookies()[0]
	return f
}

func (f *fixture) ok(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.st.DB.ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
}

func (f *fixture) do(method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1000" // the probes answer this host only
	if f.session != nil {
		r.AddCookie(f.session)
	}
	if f.bearer != "" {
		r.Header.Set("Authorization", f.bearer)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	f.bodies.Write(rec.Body.Bytes())
	return rec
}

// call calls an API route and wants its status; an error has to say what is wrong.
func (f *fixture) call(method, path, body string, want int) *httptest.ResponseRecorder {
	f.t.Helper()
	rec := f.do(method, "/api/v1/"+path, body)
	if rec.Code != want {
		f.t.Fatalf("%s %s %s = %d %s, want %d", method, path, body, rec.Code, rec.Body, want)
	}
	if want >= 400 {
		var b struct{ Error string }
		if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil || b.Error == "" {
			f.t.Errorf("%s %s: body %q carries no error", method, path, rec.Body)
		}
	}
	return rec
}

func parse[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	return v
}

func get[T any](f *fixture, path string) T {
	f.t.Helper()
	return parse[T](f.t, f.call("GET", path, "", http.StatusOK))
}

func at(before time.Duration) int64 { return t0.Add(-before).UnixMilli() }

// household has two devices, the laptop with an open and a resolved incident.
func (f *fixture) household() {
	f.t.Helper()
	f.exec(`INSERT INTO device (id, mac, name, first_seen, last_seen, queries, blocked, muted_until) VALUES
		(1, '02:00:00:00:00:01', 'laptop', ?1, ?2, 20, 3, ?4), (2, NULL, '', ?1, ?3, 5, 0, ?3)`,
		at(48*time.Hour), at(time.Minute), at(time.Hour), at(-time.Hour))
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES
		('192.168.1.10', 1, ?1), ('2001:db8::10', 1, ?2), ('192.168.1.20', 2, ?1)`, at(time.Hour), at(time.Minute))
	f.exec(`INSERT INTO incident (id, device_id, indicator, list_id, class, state, count, first_seen, last_seen) VALUES
		(1, 1, 'bad.example', 5, 'threat', 'open', 3, ?1, ?2),
		(2, 1, 'old.example', 999, 'threat', 'resolved', 1, ?1, ?1)`, at(2*time.Hour), at(time.Minute))
}

// signals adds to household two open signals of the laptop and one that went into a behaviour incident of the other
// device, and a normal entry of each source.
func (f *fixture) signals() {
	f.t.Helper()
	f.exec(`INSERT INTO incident (id, device_id, kind, indicator, class, state, count, first_seen, last_seen) VALUES
		(3, 2, 'behaviour', 'behaviour', 'threat', 'open', 1, ?1, ?1)`, at(10*time.Minute))
	f.exec(`INSERT INTO signal (id, device_id, kind, subject, detail, state, count, first_seen, last_seen, closed_at,
		incident_id, counted_at) VALUES
		(1, 1, 'new_destination', 'fresh.example', '{}', 'open', 2, ?1, ?2, NULL, NULL, ?1),
		(2, 1, 'nx_burst', '', '{"count":47}', 'open', 1, ?3, ?3, NULL, NULL, ?3),
		(3, 2, 'lookup_data', 'tunnel.example', '{"count":30}', 'escalated', 1, ?1, ?3, ?3, 3, ?1)`,
		at(time.Hour), at(2*time.Minute), at(10*time.Minute))
	f.exec(`INSERT INTO domain_age (domain, registered_at, checked_at) VALUES ('fresh.example', ?1, ?2),
		('tunnel.example', NULL, ?2)`, at(48*time.Hour), at(time.Minute))
	f.exec(`INSERT INTO normal (id, device_id, kind, subject, source, created_at, last_seen) VALUES
		(1, 1, 'beacon', 'update.example', 'owner', ?1, ?1), (2, 1, 'beacon', 'own.example', 'learned', ?2, ?2)`,
		at(time.Hour), at(time.Minute))
}

// query adds one row of the query log, and counts it for the top lists as the log does.
func (f *fixture) query(age time.Duration, device any, name, result, rule string, listID any) {
	f.t.Helper()
	f.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule, answer_ip,
		duration_ms) VALUES (?, ?, '192.168.1.10', ?, 1, ?, 0, 0, ?, ?, '', 12)`,
		at(age), device, name, result, listID, rule)
	hour, blocked := at(age)-at(age)%time.Hour.Milliseconds(), result != store.ResultAllowed
	if device != nil {
		f.exec(`INSERT INTO device_hour (hour, device_id, queries, blocked) VALUES (?, ?, 1, ?)
			ON CONFLICT DO UPDATE SET queries = queries + 1, blocked = blocked + excluded.blocked`, hour, device, blocked)
	}
	if blocked {
		f.exec(`INSERT INTO blocked_hour (hour, name, result, count) VALUES (?, ?, ?, 1)
			ON CONFLICT DO UPDATE SET count = count + 1`, hour, name, result)
	}
}

var dataRoutes = []struct {
	method, path, body string
	want               int // with a session, in this order, on household and signals
}{
	{"GET", "overview", "", 200},
	{"GET", "features", "", 200},
	{"GET", "incidents", "", 200},
	{"GET", "incidents/1", "", 200},
	{"POST", "incidents/1/resolve", "", 204},
	{"POST", "incidents/1/allow", "", 204},
	{"GET", "signals", "", 200},
	{"POST", "signals/1/dismiss", "", 204},
	{"POST", "signals/2/normal", "", 204},
	{"GET", "normals", "", 200},
	{"DELETE", "normals/1", "", 204},
	{"GET", "behaviour", "", 200},
	{"PUT", "behaviour", `{"sensitivity":"low","digestHour":0,"rdap":false,"weeklySummary":false}`, 200},
	{"GET", "model", "", 200},
	{"GET", "queries", "", 200},
	{"GET", "logs", "", 200},
	{"GET", "devices", "", 200},
	{"GET", "devices/merge-targets", "", 200},
	{"POST", "devices/1/mute", `{"hours":1}`, 204},
	{"GET", "lists", "", 200},
	{"POST", "lists", `{"url":"https://own.example/x.txt","class":"nuisance"}`, 201},
	{"PUT", "lists/1", `{"enabled":true}`, 204},
	{"DELETE", "lists/13", "", 204},     // the first one after the catalogue's
	{"GET", "lists/1/content", "", 400}, // of the catalogue, not pasted
	{"POST", "lists/1/refresh", "", 204},
	{"GET", "rules", "", 200},
	{"PUT", "rules/x.example", `{"action":"block"}`, 204},
	{"DELETE", "rules/x.example?action=block", "", 204},
	{"GET", "channels", "", 200},
	{"POST", "channels", `{"name":"phone","url":"ntfy://ntfy.example/topic"}`, 201},
	{"PUT", "channels/1", `{"enabled":false}`, 204},
	{"POST", "channels/1/test", "", 200},
	{"DELETE", "channels/1", "", 204},
	{"GET", "lookup?domain=x.example", "", 200},
	{"GET", "pause", "", 200},
	{"PUT", "pause", `{"minutes":5}`, 200},
	{"DELETE", "pause", "", 200},
	{"GET", "dns", "", 200},
	{"PUT", "dns", dnsJSON, 200},
	{"GET", "dns/cache?search=x", "", 200},
	{"POST", "dns/cache/clear", "", 204},
	{"DELETE", "dns/cache/entries?search=x", "", 200},
	{"GET", "statistics", "", 200},
	{"PUT", "statistics/hidden/noise.example", "", 204},
	{"DELETE", "statistics/hidden/noise.example", "", 204},
	{"GET", "rewrites", "", 200},
	{"POST", "rewrites", `{"domain":"nas.example","answer":"192.0.2.1"}`, 201},
	{"DELETE", "rewrites/1", "", 204},
	{"GET", "addrinfo", "", 200},
	{"PUT", "addrinfo", `{"key":"k"}`, 204},
	{"DELETE", "addrinfo", "", 204},
	{"GET", "safesearch", "", 200},
	{"GET", "services", "", 200},
	{"GET", "policies", "", 200},
	{"POST", "policies", `{"name":"Kids"}`, 201},
	{"PUT", "policies/2", `{"name":"Children"}`, 204},
	{"PUT", "policies/2/rules/games.example", `{"action":"block"}`, 204},
	{"DELETE", "policies/2/rules/games.example?action=block", "", 204},
	{"PUT", "policies/2/lists/1", `{"enabled":true}`, 204},
	{"PUT", "policies/2/pause", `{"minutes":5}`, 200},
	{"DELETE", "policies/2/pause", "", 200},
	{"PUT", "devices/1/policy", `{"policy":2}`, 204},
	{"DELETE", "policies/2", "", 204},
	{"PUT", "devices/1/name", `{"name":"Laptop"}`, 204},
	{"POST", "devices/1/identify", "", 200},
	{"GET", "devices/1/identify", "", 200},
	{"GET", "identify", "", 200},
	{"PUT", "identify", `{"enabled":false}`, 204},
	{"DELETE", "devices/1/same-as", "", 204},
	{"PUT", "devices/1/freeze", "", 409}, // still learning
	{"GET", "devices/1/frozen", "", 200},
	{"PUT", "devices/1/frozen/a.example", "", 409},
	{"DELETE", "devices/1/frozen/a.example", "", 404},
	{"DELETE", "devices/1/freeze", "", 204},
	{"PUT", "devices/1/ban", "", 409}, // its MAC is not visible
	{"DELETE", "devices/1/ban", "", 204},
	{"POST", "devices/2/merge", `{"into":1}`, 204},
	{"DELETE", "devices/1", "", 204},
	{"GET", "silent-devices", "", 200},
	{"PUT", "silent-devices/02:00:00:00:00:0a/expected", "", 404},
	{"DELETE", "silent-devices/02:00:00:00:00:0a/expected", "", 404},
	{"GET", "update", "", 200},
	{"PUT", "update", `{"enabled":false}`, 204},
	{"POST", "update/check", "", 204},
	{"POST", "update/install", `{"version":"0.2.0"}`, 409},
	{"GET", "upstreams", "", 200},
	{"POST", "upstreams", `{"address":"tls://192.0.2.3"}`, 201},
	{"PUT", "upstreams/order", `{"ids":[3,1,2]}`, 204},
	{"DELETE", "upstreams/1", "", 204},
	{"GET", "dns-routes", "", 200},
	{"POST", "dns-routes", `{"name":"R","domains":["a.example"],"upstreams":[{"address":"tls://192.0.2.9"}]}`, 201},
	{"PUT", "dns-routes/order", `{"ids":[1]}`, 204},
	{"PUT", "dns-routes/1", `{"name":"S","domains":["b.example"],"upstreams":[{"id":1}]}`, 204},
	{"DELETE", "dns-routes/1", "", 204},
	{"POST", "redirect-check", "", 201},
	{"GET", "redirect-check/unknown", "", 404},
	{"POST", "detection-test", "", 201},
	{"GET", "detection-test/unknown", "", 404},
	{"GET", "backup", "", 200},
	{"POST", "backup", backupJSON, 200},
}

func TestDataRoutes_needASession(t *testing.T) {
	f := newFixture(t)
	f.household()
	f.signals()
	for _, setup := range []bool{false, true} {
		if setup { // signed out, not just never set up
			f.call("POST", "auth/setup", `{"password":"correct horse"}`, http.StatusNoContent)
		}
		for _, r := range dataRoutes {
			f.call(r.method, r.path, r.body, http.StatusUnauthorized)
		}
		f.call("GET", "nope", "", http.StatusUnauthorized)
	}
	if got, want := len(dataRoutes), len(api{}.patterns()); got != want {
		t.Errorf("%d routes tested, the API has %d", got, want)
	}
}

func TestDataRoutes_answerASession(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	for _, r := range dataRoutes {
		f.call(r.method, r.path, r.body, r.want)
	}
}

const apiToken = "fedcba9876543210fedcba9876543210"

func TestAPIToken_noneConfigured(t *testing.T) {
	f := newFixture(t)
	f.bearer = "Bearer " + apiToken
	f.call("GET", "overview", "", http.StatusUnauthorized)
}

func TestAPIToken_onlyReads(t *testing.T) {
	f := newTokenFixture(t, apiToken)
	session := f.call("POST", "auth/setup", `{"password":"correct horse"}`, http.StatusNoContent).Result().Cookies()[0]
	f.household()

	f.bearer = "Bearer " + apiToken[1:]
	f.call("GET", "overview", "", http.StatusUnauthorized)
	f.bearer = "bearer " + apiToken
	f.call("GET", "overview", "", http.StatusOK)
	f.bearer = "Bearer " + apiToken
	f.call("GET", "overview", "", http.StatusOK)
	f.call("GET", "queries", "", http.StatusOK)
	if rec := f.do("HEAD", "/api/v1/backup", ""); rec.Code != http.StatusForbidden {
		t.Errorf("HEAD backup = %d, want 403", rec.Code)
	}

	pause := f.call("GET", "pause", "", http.StatusOK).Body.String()
	for pattern := range (api{}).patterns() {
		method, path, _ := strings.Cut(pattern, " ")
		path = strings.NewReplacer("/api/v1/", "", "{id}", "1", "{list}", "1").Replace(path)
		if method != "GET" || path == "backup" {
			f.call(method, path, `{"minutes":5}`, http.StatusForbidden)
			continue
		}
		// Some want a parameter: what counts is that the guard let it through.
		if rec := f.do(method, "/api/v1/"+path, ""); rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
			t.Errorf("%s = %d, the token must read it", pattern, rec.Code)
		}
	}
	f.call("POST", "auth/password", `{"old":"correct horse","new":"battery staple"}`, http.StatusForbidden)
	if got := f.call("GET", "pause", "", http.StatusOK).Body.String(); got != pause {
		t.Errorf("pause = %s, was %s", got, pause)
	}
	f.call("POST", "auth/login", `{"password":"correct horse"}`, http.StatusNoContent)

	f.session = session // wins over the token
	f.call("GET", "backup", "", http.StatusOK)

	if strings.Contains(f.bodies.String(), apiToken) || strings.Contains(f.log.String(), apiToken) {
		t.Error("the token got out")
	}
}

// macs adds to household three MACs of the laptop, one of the other device, and device 3: too old for the list, and
// suggested to be the other device.
func (f *fixture) macs() {
	f.t.Helper()
	f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES
		('02:00:00:00:00:04', 1, ?1, ?2, 'owner'), ('02:00:00:00:00:03', 1, ?1, ?2, 'name'),
		('02:00:00:00:00:01', 1, ?2, ?3, 'seen'), ('02:00:00:00:00:02', 2, ?2, ?2, 'seen')`,
		at(48*time.Hour), at(time.Hour), at(time.Minute))
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (3, 'phone', ?1, ?1)`, at(8*24*time.Hour))
	f.exec(`UPDATE device SET same_as = 3 WHERE id = 2`)
}

// macNames are the MACs of a device with how they came to it, in the API's order.
func macNames(d deviceBody) []string {
	var out []string
	for _, m := range d.MACs {
		out = append(out, m.MAC+" "+m.Joined)
	}
	return out
}

func TestDevices_macsAndSameAs(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.macs()
	f.exec(`INSERT INTO device (id, first_seen, last_seen) VALUES (4, ?1, ?1)`, at(2*time.Hour))
	ds := get[devicesBody](f, "devices").Devices
	if len(ds) != 3 || ds[0].ID != 1 || ds[1].ID != 2 || ds[2].ID != 4 {
		t.Fatalf("devices = %+v", ds)
	}
	if got, want := macNames(ds[0]), []string{
		"02:00:00:00:00:01 seen", "02:00:00:00:00:03 name", "02:00:00:00:00:04 owner",
	}; !slices.Equal(got, want) {
		t.Errorf("MACs = %q, want %q", got, want)
	}
	if m := ds[0].MACs[0]; !m.FirstSeen.Equal(t0.Add(-time.Hour)) || !m.LastSeen.Equal(t0.Add(-time.Minute)) {
		t.Errorf("seen from %v to %v", m.FirstSeen, m.LastSeen)
	}
	if ds[2].MACs == nil {
		t.Error("no MACs is null, want []")
	}
	if ds[0].SameAs != nil {
		t.Errorf("suggestion = %+v, want none", ds[0].SameAs)
	}
	if s := ds[1].SameAs; s == nil || s.ID != 3 || s.Name != "phone" || !s.LastSeen.Equal(t0.Add(-8*24*time.Hour)) {
		t.Errorf("suggestion = %+v", s)
	}
}

// Devices of one name are told apart wherever one is named; the name itself stays, the form to rename one has it.
func TestDeviceLabel(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	f.query(time.Minute, 1, "a.example", "allowed", "", nil)
	labels := func() []string {
		var out []string
		ds := get[devicesBody](f, "devices").Devices
		slices.SortFunc(ds, func(a, b deviceBody) int { return int(a.ID - b.ID) })
		for _, d := range ds {
			out = append(out, d.Label)
		}
		return out
	}
	if got := labels(); !slices.Equal(got, []string{"laptop", ""}) {
		t.Errorf("labels = %q", got)
	}
	f.exec(`UPDATE device SET name = 'Laptop', same_as = 1 WHERE id = 2`)
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (3, 'laptop', ?1, ?1), (4, 'laptop', ?1, ?1)`, at(time.Hour))
	// IPv4 first, though the IPv6 one was seen last.
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('fd00::a:1239', 3, 1), ('fd00::20', 2, ?)`, at(0))
	const first = "laptop\u2002·\u200200:01"
	if got, want := labels(), []string{
		first, "Laptop\u2002·\u2002192.168.1.20", "laptop\u2002·\u2002fd00::a:1239", "laptop",
	}; !slices.Equal(got, want) {
		t.Errorf("labels = %q, want %q", got, want)
	}
	// Sorted by it, the rows of one stay together.
	f.exec(`INSERT INTO incident (id, device_id, indicator, class, state, count, first_seen, last_seen) VALUES
		(11, 4, 'a.example', 'threat', 'open', 1, 1, 1), (12, 3, 'a.example', 'threat', 'open', 1, 2, 2),
		(13, 4, 'b.example', 'threat', 'open', 1, 3, 3), (14, 3, 'b.example', 'threat', 'open', 1, 4, 4)`)
	var order []int64
	for _, i := range get[incidentsBody](f, "incidents?sort=device").Incidents {
		if i.ID > 10 {
			order = append(order, i.DeviceID)
		}
	}
	if !slices.Equal(order, []int64{4, 4, 3, 3}) {
		t.Errorf("sorted by device: %v", order)
	}
	o := get[overviewBody](f, "overview")
	for where, got := range map[string]string{
		"queries":     get[queriesBody](f, "queries").Queries[0].DeviceName,
		"incident":    get[incidentDetail](f, "incidents/1").DeviceName,
		"signals":     get[signalsBody](f, "signals").Signals[0].DeviceName,
		"top devices": o.TopDevices[0].Name,
		"suggestion":  o.Suggestions[0].SameAs.Name,
		"same as": get[devicesBody](f, "devices").Devices[slices.IndexFunc(get[devicesBody](f, "devices").Devices,
			func(d deviceBody) bool { return d.ID == 2 })].SameAs.Name,
		"merge": get[mergeTargetsBody](f, "devices/merge-targets").Devices[0].Name,
	} {
		if got != first {
			t.Errorf("%s: %q, want %q", where, got, first)
		}
	}
	if d := get[devicesBody](f, "devices").Devices[0]; d.Name != "laptop" {
		t.Errorf("name = %q", d.Name)
	}

	// A long name gives way, not what tells the two apart.
	const address = "2001:0db8:1111:2222:3333:4444:5555:6666"
	f.exec(`UPDATE device SET name = ?`, strings.Repeat("n", 80))
	f.exec(`UPDATE device_addr SET ip = ? WHERE device_id = 3`, address)
	want := strings.Repeat("n", 39) + "…\u2002·\u2002" + address
	if got := labels()[2]; got != want || utf8.RuneCountInString(got) != store.MaxTwinLabel {
		t.Errorf("label = %q, want %q", got, want)
	}
}

func TestOverview_suggestions(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.macs()
	f.exec(`UPDATE device SET same_as_why = 'lookups' WHERE id = 2`)
	read := func() ([]suggestion, int) {
		b := get[overviewBody](f, "overview")
		return b.Suggestions, b.SuggestionCount
	}
	before := get[overviewBody](f, "overview").State
	got, n := read()
	want := suggestion{ID: 2, Address: "192.168.1.20", SameAs: sameAsBody{
		ID: 3, Name: "phone", LastSeen: t0.Add(-8 * 24 * time.Hour), Why: "lookups",
	}}
	if n != 1 || len(got) != 1 || got[0] != want {
		t.Fatalf("suggestions = %+v (%d), want %+v", got, n, want)
	}
	for _, change := range []string{
		`UPDATE device SET frozen_at = 1 WHERE id = 3`, `UPDATE device SET frozen_at = NULL, banned_at = 1 WHERE id = 3`,
		`UPDATE device SET banned_at = NULL, policy_id = 2 WHERE id = 3`,
		`UPDATE device SET policy_id = NULL, muted_until = 9e15 WHERE id = 2`,
		`UPDATE device SET policy_id = NULL, muted_until = NULL`,
	} {
		if strings.Contains(change, "muted_until = NULL") {
			f.exec(`INSERT INTO normal (device_id, kind, source, created_at, last_seen) VALUES (3, 'beacon', 'owner', 1, 1)`)
		}
		f.exec(`INSERT OR IGNORE INTO policy (id, name) VALUES (2, 'Kids')`)
		f.exec(change)
		if got, _ := read(); len(got) != 1 || !got[0].Held {
			t.Errorf("%s: %+v, want it held", change, got)
		}
	}
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 10 UNION ALL SELECT i + 1 FROM n WHERE i < 14)
		INSERT INTO device (id, first_seen, last_seen, same_as) SELECT i, ?1, ?1, 1 FROM n`, at(time.Hour))
	if got, n := read(); len(got) != overviewSuggestions || n != 6 {
		t.Errorf("%d of %d, want %d of 6", len(got), n, overviewSuggestions)
	}
	f.exec(`UPDATE device SET last_seen = ? WHERE same_as IS NOT NULL`, at(deviceAge+time.Hour))
	if got, n := read(); got == nil || len(got) != 0 || n != 0 {
		t.Errorf("not seen for long: %+v (%d)", got, n)
	}
	if after := get[overviewBody](f, "overview").State; after != before {
		t.Errorf("state %q, was %q", after, before)
	}
}

// Restored MACs were never seen: the one the device is shown with still comes first.
func TestDevices_macsNeverSeen(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES
		('02:00:00:00:00:01', 1, 0, 0, 'seen'), ('02:00:00:00:00:00', 1, 0, 0, 'seen')`)
	d := get[devicesBody](f, "devices").Devices[0]
	want := []string{"02:00:00:00:00:01 seen", "02:00:00:00:00:00 seen"}
	if got := macNames(d); d.MAC != "02:00:00:00:00:01" || !slices.Equal(got, want) {
		t.Errorf("MACs of %s = %q, want %q", d.MAC, got, want)
	}
}

// Those the list leaves out too: that is where a returning phone belongs.
func TestDevices_mergeTargets(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.macs()
	f.exec(`INSERT INTO device (id, name, first_seen, last_seen) VALUES (4, 'restored', 0, 0)`)
	if ds := get[devicesBody](f, "devices").Devices; len(ds) != 2 {
		t.Fatalf("listed = %+v, want the two seen lately", ds)
	}
	f.exec(`UPDATE device SET frozen_at = 1 WHERE id = 3`)
	f.exec(`UPDATE device SET banned_at = 1 WHERE id = 2`)
	got := get[mergeTargetsBody](f, "devices/merge-targets").Devices
	want := []mergeTarget{
		{1, "laptop", "192.168.1.10", fromMillis(at(time.Minute)), false, false},
		{2, "", "192.168.1.20", fromMillis(at(time.Hour)), false, true},
		{3, "phone", "", fromMillis(at(8 * 24 * time.Hour)), true, false},
		{4, "restored", "", fromMillis(0), false, false},
	}
	if !slices.Equal(got, want) {
		t.Errorf("targets = %+v, want %+v", got, want)
	}
	f.call("POST", "devices/2/merge", `{"into":4}`, 204)
	if got := get[mergeTargetsBody](f, "devices/merge-targets").Devices; len(got) != 3 || got[1].ID != 4 {
		t.Errorf("targets after a merge into the restored one = %+v", got)
	}
}

func TestDevices_merge(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.macs()
	for _, r := range []struct {
		path, body string
		want       int
	}{
		{"devices/2/merge", `{"into":2}`, 400},
		{"devices/2/merge", `{}`, 400},
		{"devices/2/merge", `{"into":0}`, 400},
		{"devices/2/merge", `{"into":99}`, 404},
		{"devices/99/merge", `{"into":1}`, 404},
		{"devices/x/merge", `{"into":1}`, 404},
	} {
		f.call("POST", r.path, r.body, r.want)
	}
	if ds := get[devicesBody](f, "devices").Devices; len(ds) != 2 {
		t.Fatalf("a refused merge left %+v", ds)
	}

	f.call("POST", "devices/2/merge", `{"into":1}`, 204)
	ds := get[devicesBody](f, "devices").Devices
	if len(ds) != 1 || ds[0].ID != 1 || ds[0].Name != "laptop" || ds[0].Queries != 25 {
		t.Fatalf("devices = %+v", ds)
	}
	if got, want := macNames(ds[0]), []string{
		"02:00:00:00:00:01 seen", "02:00:00:00:00:02 owner", "02:00:00:00:00:03 name", "02:00:00:00:00:04 owner",
	}; !slices.Equal(got, want) {
		t.Errorf("MACs = %q, want %q", got, want)
	}
	f.call("POST", "devices/2/merge", `{"into":1}`, 404)
}

func TestDevices_declineSameAs(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.macs()
	f.call("DELETE", "devices/2/same-as", "", 204)
	if d := get[devicesBody](f, "devices").Devices[1]; d.ID != 2 || d.SameAs != nil {
		t.Errorf("device = %+v", d)
	}
	var off string
	f.ok(f.st.DB.QueryRowContext(t.Context(), `SELECT group_concat(id || ':' || same_as_off, ' ' ORDER BY id) FROM device`).
		Scan(&off))
	if off != "1:0 2:1 3:0" {
		t.Errorf("declined = %s", off)
	}
	f.call("DELETE", "devices/99/same-as", "", 404)
	f.call("DELETE", "devices/x/same-as", "", 404)
}

func TestDevices_ban(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.macs()
	want := func(visible, banned bool) {
		t.Helper()
		d := get[devicesBody](f, "devices").Devices[0]
		if d.ID != 1 || d.MACVisible != visible || (d.BannedAt != nil) != banned || d.FrozenAt != nil {
			t.Errorf("device = %+v", d)
		}
	}
	want(false, false)
	if body := f.call("PUT", "devices/1/ban", "", 409).Body.String(); !strings.Contains(body, "not visible here") {
		t.Errorf("answer = %s", body)
	}
	f.visible = map[netip.Addr]string{netip.MustParseAddr("192.168.1.10"): "02:00:00:00:00:01"}
	want(true, false)
	f.call("PUT", "devices/1/ban", "", 204)
	want(true, true)
	f.visible = nil
	want(false, true)
	f.call("DELETE", "devices/1/ban", "", 204)
	want(false, false)
	for _, r := range [][2]string{{"PUT", "devices/99/ban"}, {"DELETE", "devices/99/ban"}, {"PUT", "devices/x/ban"}} {
		f.call(r[0], r[1], "", 404)
	}

	// Not asked for long, and still in the list: else nobody could lift it.
	f.exec(`UPDATE device SET banned_at = 1 WHERE id = 3`)
	if ds := get[devicesBody](f, "devices").Devices; len(ds) != 3 || ds[2].ID != 3 || ds[2].BannedAt == nil {
		t.Errorf("devices = %+v", ds)
	}
}

// A ban misses an address only the device itself says is its own: the list names it.
func TestDevices_unenforced(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.macs()
	told := netip.MustParseAddr("fd00:1::3")
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES ('fd00:1::3', 1, 1)`)
	f.ok(f.devices.Told(t.Context(), map[netip.Addr]string{told: "02:00:00:00:00:01"}, f.now))
	want := func(addrs ...string) {
		t.Helper()
		if d := get[devicesBody](f, "devices").Devices[0]; d.ID != 1 || !slices.Equal(d.Unenforced, addrs) {
			t.Errorf("device = %+v, want unenforced %q", d, addrs)
		}
	}
	want() // nothing is enforced for it here
	f.visible = map[netip.Addr]string{netip.MustParseAddr("192.168.1.10"): "02:00:00:00:00:01"}
	want("fd00:1::3")
	// Nor do old IPv4 addresses push it out, though they are listed first.
	f.exec(`UPDATE device_addr SET last_seen = 2 WHERE ip = 'fd00:1::3'`)
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO device_addr (ip, device_id, last_seen) SELECT '10.0.0.' || i, 1, 1 FROM n`, maxAddresses)
	want("fd00:1::3")
	f.visible[told] = "02:00:00:00:00:01"
	want()
}

func TestDevices_freeze(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.macs()
	want := func(freeze string, frozen bool, domains ...string) {
		t.Helper()
		d := get[devicesBody](f, "devices").Devices[0]
		if d.ID != 1 || d.Freeze != freeze || (d.FrozenAt != nil) != frozen || d.FrozenDomains != len(domains) {
			t.Errorf("device = %+v", d)
		}
		var got []string
		for _, d := range get[frozenBody](f, "devices/1/frozen").Domains {
			if d.AddedAt.IsZero() {
				t.Errorf("%s has no date", d.Domain)
			}
			got = append(got, d.Domain+" "+d.Source)
		}
		if !slices.Equal(got, domains) {
			t.Errorf("domains = %q, want %q", got, domains)
		}
	}
	refused := func(why string) {
		t.Helper()
		if body := f.call("PUT", "devices/1/freeze", "", 409).Body.String(); !strings.Contains(body, why) {
			t.Errorf("answer = %s, want %q", body, why)
		}
	}
	want("learning", false)
	refused("the device is still learning")
	f.exec(`UPDATE device SET learned_at = 1 WHERE id = 1`)
	want("mac", false)
	refused("its MAC address is not visible here")
	f.visible = map[netip.Addr]string{netip.MustParseAddr("192.168.1.10"): "02:00:00:00:00:01"}
	want("", false)

	f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen, queries) VALUES (1, 'known.example', 1, 1, 1)`)
	f.call("PUT", "devices/1/freeze", "", 204)
	want("", true, "known.example snapshot")
	f.call("PUT", "devices/1/frozen/www.new.example", "", 204)
	f.call("PUT", "devices/1/frozen/nas", "", 400)
	want("", true, "known.example snapshot", "new.example owner")
	f.call("DELETE", "devices/1/frozen/known.example", "", 204)
	want("", true, "new.example owner")

	f.exec(`INSERT INTO signal (id, device_id, kind, subject, detail, state, count, first_seen, last_seen, counted_at)
		VALUES (1, 1, 'frozen', 'refused.example', '{}', 'open', 1, 1, 1, 1)`)
	f.call("POST", "signals/1/normal", "", 204)
	want("", true, "new.example owner", "refused.example owner")

	f.visible = nil // frozen, but nothing is refused here
	f.exec(`UPDATE device SET learned_at = NULL WHERE id = 1`)
	want("mac", true, "new.example owner", "refused.example owner")
	f.call("DELETE", "devices/1/freeze", "", 204)
	want("learning", false)
	for _, r := range [][2]string{
		{"PUT", "devices/99/freeze"}, {"DELETE", "devices/99/freeze"}, {"GET", "devices/99/frozen"},
		{"PUT", "devices/99/frozen/a.example"}, {"DELETE", "devices/99/frozen/a.example"}, {"PUT", "devices/x/freeze"},
	} {
		f.call(r[0], r[1], "", 404)
	}
}

// The UI maps over every array, so an empty one must not be null.
func TestEmptyArrays(t *testing.T) {
	f := signedIn(t)
	f.serveList(filter.Threat, "bad.example") // without a threat list there is a reason
	for path, keys := range map[string][]string{
		"overview":  {"openIncidents", "topDevices", "topBlocked", "reasons", "pausedPolicies"},
		"incidents": {"incidents"}, "queries": {"queries"}, "devices": {"devices"}, "channels": {"channels"},
		"rules": {"allow", "block"}, "signals": {"signals", "reasons"}, "normals": {"normals"},
		"dns": {"rateLimitExempt"}, "rewrites": {"rewrites"}, "lookup?domain=x.example": {"rewrite"},
		"devices/merge-targets": {"devices"}, "dns/cache?search=x": {"entries"},
		"statistics": {"types", "codes", "topNames", "hiddenNames", "lists"}, "logs?q=no-such-line": {"logs"},
	} {
		b := get[map[string]json.RawMessage](f, path)
		for _, k := range keys {
			if string(b[k]) != "[]" {
				t.Errorf("%s: %s = %s, want []", path, k, b[k])
			}
		}
	}
	f.household()
	if b := get[map[string]json.RawMessage](f, "devices/1/frozen"); string(b["domains"]) != "[]" {
		t.Errorf("frozen domains = %s, want []", b["domains"])
	}
	b := get[map[string]json.RawMessage](f, "incidents/2")
	if string(b["lookups"]) != "[]" || string(b["signals"]) != "[]" || string(b["deliveries"]) != "[]" {
		t.Errorf("incident = %s", b)
	}
}

func TestOpenRoutes(t *testing.T) {
	f := newFixture(t)
	if got := f.call("GET", "auth/state", "", 200).Body.String(); !strings.Contains(got, `"setup":false`) {
		t.Errorf("state = %s", got)
	}
	if rec := f.do("GET", "/healthz", ""); rec.Code != http.StatusOK {
		t.Errorf("/healthz = %d", rec.Code)
	}
}

func TestRoot_servesUIWithSecurityHeaders(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/", "/incidents"} {
		rec := f.do("GET", path, "")
		if rec.Code != http.StatusOK || rec.Body.String() != "INDEX" {
			t.Errorf("%s = %d %q, want 200 and the shell", path, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != csp {
			t.Errorf("CSP = %q, want %q", got, csp)
		}
	}
}

// An unknown API path must never come back as the UI's shell.
func TestUnknownAPIRouteIs404(t *testing.T) {
	f := signedIn(t)
	for _, path := range []string{"/api/v1/nope", "/api/v1/status", "/api/nope"} {
		if rec := f.do("GET", path, ""); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", path, rec.Code)
		}
	}
}

func TestBadInput(t *testing.T) {
	f := signedIn(t)
	f.household()
	for _, r := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", "incidents?state=other", "", 400},
		{"GET", "incidents/99", "", 404},
		{"GET", "incidents/x", "", 404},
		{"POST", "incidents/99/resolve", "", 404},
		{"POST", "incidents/99/allow", "", 404},
		{"GET", "signals?state=escalated", "", 400},
		{"GET", "signals?device=x", "", 400},
		{"GET", "signals?kind=ads", "", 400},
		{"POST", "signals/99/dismiss", "", 404},
		{"POST", "signals/x/dismiss", "", 404},
		{"POST", "signals/99/normal", "", 404},
		{"DELETE", "normals/99", "", 404},
		{"PUT", "behaviour", `{"digestHour":8,"rdap":true,"weeklySummary":true}`, 400},
		{"PUT", "behaviour", `{"sensitivity":"low","rdap":true,"weeklySummary":true}`, 400},
		{"PUT", "behaviour", `{"sensitivity":"low","digestHour":8,"weeklySummary":true}`, 400},
		{"PUT", "behaviour", `{"sensitivity":"low","digestHour":8,"rdap":true}`, 400},
		{"PUT", "behaviour", `{"sensitivity":"max","digestHour":8,"rdap":true,"weeklySummary":true}`, 400},
		{"PUT", "behaviour", `{"sensitivity":"low","digestHour":24,"rdap":true,"weeklySummary":true}`, 400},
		{"GET", "queries?before=x", "", 400},
		{"GET", "queries?device=x", "", 400},
		{"GET", "queries?result=x", "", 400},
		{"POST", "devices/1/mute", `{"hours":721}`, 400},
		{"POST", "devices/1/mute", `{"hours":-1}`, 400},
		{"POST", "devices/1/mute", `{}`, 400},
		{"POST", "devices/99/mute", `{"hours":1}`, 404},
		{"POST", "lists", `{"url":"ftp://x.example/s3cret","class":"nuisance"}`, 400},
		{"POST", "lists", `{"url":"https://x.example/","class":"x"}`, 400},
		{"POST", "lists", `{`, 400},
		{"PUT", "lists/1", `{}`, 400},
		{"PUT", "lists/99", `{"enabled":true}`, 404},
		{"DELETE", "lists/1", "", 409},
		{"DELETE", "lists/99", "", 404},
		{"PUT", "rules/no%20domain", `{"action":"block"}`, 400},
		{"PUT", "rules/x.example", `{}`, 400},
		{"PUT", "rules/x.example", `{"action":"drop"}`, 400},
		{"DELETE", "rules/no%20domain", "", 400},
		{"POST", "lists", `{"url":"` + strings.Repeat("a", maxListBody) + `","class":"nuisance"}`, 413},
		{"POST", "lists", `{"url":"https://x.example/s3cret","content":"x.example","class":"nuisance"}`, 400},
		{"POST", "lists", `{"content":"s3cret line","class":"nuisance"}`, 400},
		{"POST", "lists", `{"content":"` + strings.Repeat("a.example\\n", 210_000) + `","class":"nuisance"}`, 400},
		{"PUT", "lists/x", `{"enabled":true}`, 404},
		{"PUT", "lists/1", `{"name":"x"}`, 409},
		{"PUT", "lists/1", `{"content":"x.example"}`, 400},
		{"PUT", "lists/99", `{"content":"x.example"}`, 404},
		{"GET", "lists/99/content", "", 404},
		{"GET", "lists/x/content", "", 404},
		{"PUT", "pause", `{}`, 400},
		{"PUT", "pause", `{"minutes":6}`, 400},
		{"PUT", "pause", `{"minutes":-5}`, 400},
		{"POST", "rewrites", `{"domain":"no domain","answer":"192.0.2.1"}`, 400},
		{"POST", "rewrites", `{"domain":"nas.example","answer":"192.168.1.400"}`, 400},
		{"POST", "rewrites", `{"domain":"nas.example"}`, 400},
		{"DELETE", "rewrites/99", "", 404},
		{"DELETE", "rewrites/x", "", 404},
		{"POST", "channels", `{"name":"","url":"ntfy://ntfy.example/s3cret"}`, 400},
		{"POST", "channels", `{"name":"x","url":"nope://ntfy.example/s3cret"}`, 400},
		{"PUT", "channels/99", `{"enabled":true}`, 404},
		{"POST", "channels/99/test", "", 404},
		{"DELETE", "channels/99", "", 404},
		{"GET", "lookup?domain=no%20domain", "", 400},
		{"GET", "lookup?domain=x.example&policy=99", "", 400},
		{"GET", "lookup?domain=x.example&policy=x", "", 400},
		{"POST", "policies", `{}`, 400},
		{"POST", "policies", `{"name":"Default"}`, 409},
		{"PUT", "policies/1", `{}`, 400},
		{"PUT", "policies/1", `{"allow":[],"block":[]}`, 400},
		{"PUT", "policies/1/rules/no%20domain", `{"action":"block"}`, 400},
		{"PUT", "policies/1/rules/x.example", `{"action":""}`, 400},
		{"DELETE", "policies/1/rules/no%20domain", "", 400},
		{"PUT", "policies/1", `{"name":" "}`, 400},
		{"PUT", "policies/1", `{"youtube":"off"}`, 400},
		{"PUT", "policies/99", `{"name":"x"}`, 404},
		{"PUT", "policies/99", `{"safeSearch":true}`, 404},
		{"PUT", "policies/99", `{"youtube":"strict"}`, 404},
		{"PUT", "policies/99", `{"keepDns":true}`, 404},
		{"PUT", "policies/99", `{"services":[]}`, 404},
		{"PUT", "policies/1", `{"services":["nosuch"]}`, 400},
		{"PUT", "policies/1", `{"freeTimes":[{"weekday":1,"from":"9:00","to":"10:00"}]}`, 400},
		{"PUT", "policies/1", `{"freeTimes":[{"weekday":0,"from":"09:00","to":"10:00"}]}`, 400},
		{"PUT", "policies/x", `{"name":"x"}`, 404},
		{"DELETE", "policies/1", "", 409},
		{"DELETE", "policies/99", "", 404},
		{"PUT", "policies/1/lists/1", `{}`, 400},
		{"PUT", "policies/1/lists/99", `{"enabled":true}`, 404},
		{"PUT", "policies/1/lists/x", `{"enabled":true}`, 404},
		{"PUT", "policies/99/lists/1", `{"enabled":true}`, 404},
		{"PUT", "policies/1/pause", `{"minutes":6}`, 400},
		{"PUT", "policies/99/pause", `{"minutes":5}`, 404},
		{"DELETE", "policies/99/pause", "", 404},
		{"PUT", "devices/1/policy", `{}`, 400},
		{"PUT", "devices/1/policy", `{"policy":0}`, 400},
		{"PUT", "devices/1/policy", `{"policy":99}`, 400},
		{"PUT", "devices/99/policy", `{"policy":1}`, 404},
		{"POST", "backup", `{`, 400},
		{"POST", "backup", `{}`, 400},
		{"POST", "backup", `{"version":3}`, 400},
		{"POST", "backup", `{"version":"` + strings.Repeat("a", maxBackupBody) + `"}`, 413},
	} {
		f.call(r.method, r.path, r.body, r.want)
	}
	if strings.Contains(f.bodies.String(), "s3cret") {
		t.Error("an error quotes the URL")
	}
}

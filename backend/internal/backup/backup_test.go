package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/catalog"
	"github.com/trick77/homeguard/internal/device"
	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/identify"
	"github.com/trick77/homeguard/internal/incident"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/homeguard/internal/update"
)

const (
	seeded  = "192.0.2.53" // the environment's upstream of every instance
	doh     = "https://192.0.2.1/s3cret/dns-query"
	channel = "ntfy://alice:s3cret@ntfy.example/topic"
	paid    = "https://me:s3cret@paid.example/s3cret/list.txt?key=s3cret"
	macKid  = "02:00:00:00:00:0a"
)

var (
	kid    = netip.MustParseAddr("192.168.1.10")
	tv     = netip.MustParseAddr("192.168.1.20")
	key    = bytes.Repeat([]byte{7}, 32)
	newKey = bytes.Repeat([]byte{8}, 32)
	now    = time.UnixMilli(1_800_000_000_000)
)

// instance is a server without its listeners, wired as cmd/homeguard does it; no goroutine of it runs.
type instance struct {
	t       *testing.T
	st      *store.Store
	log     bytes.Buffer
	filter  *filter.Filter
	lists   *lists.Manager
	devices *device.Devices
	conf    *dnsconf.Conf
	engine  *behaviour.Engine
	tracker *incident.Tracker
	s       *Service

	macs map[netip.Addr]string

	// What was handed on last.
	settings  dnsconf.Settings
	rewrites  []dnsconf.Rewrite
	upstreams []string
	pauses    map[int64]time.Time
	safe      map[int64]safesearch.Choice
}

func newInstance(t *testing.T, key []byte) *instance {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	i := &instance{t: t, st: st, macs: map[netip.Addr]string{}, pauses: map[int64]time.Time{}}
	log := slog.New(slog.NewTextHandler(&i.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	clock := func() time.Time { return now }
	i.filter = filter.New(filter.Options{
		Dir: t.TempDir(), Refresh: time.Hour, Client: http.DefaultClient, Log: log,
		OnUpdate: func(s filter.ListState) { i.lists.Updated(s) },
	})
	i.lists = lists.New(lists.Options{
		DB: st.DB, Filter: i.filter, Log: log, Now: clock,
		OnPolicyPause: func(policy int64, until time.Time) { i.pauses[policy] = until },
		OnSafeSearch:  func(by map[int64]safesearch.Choice) { i.safe = by },
	})
	i.ok(i.lists.Start(t.Context()))
	i.devices = device.New(device.Options{
		DB: st.DB, Log: log, MAC: func(ip netip.Addr) (string, bool) { m, ok := i.macs[ip]; return m, ok },
	})
	i.ok(i.devices.Load(t.Context()))
	i.tracker, err = incident.New(incident.Options{
		DB: st.DB, Log: log, Now: clock, Key: key, Device: i.devices.Resolve,
		Send:         func(context.Context, string, notify.Message) error { return nil },
		RulesChanged: func() {},
	})
	i.ok(err)
	i.engine = behaviour.New(behaviour.Options{DB: st.DB, Log: log, Now: clock, Buffer: 1})
	env, err := dnsproxy.ParseUpstream(seeded)
	i.ok(err)
	i.conf = dnsconf.New(dnsconf.Options{
		DB: st.DB, Log: log, Now: clock, CacheSize: 10_000, Upstreams: []dnsproxy.Upstream{env},
		Probe:      func(context.Context, dnsproxy.Upstream) error { return nil },
		OnSettings: func(s dnsconf.Settings) { i.settings = s },
		OnRewrites: func(rs []dnsconf.Rewrite) { i.rewrites = rs },
		OnUpstreams: func(us []dnsproxy.Upstream) {
			i.upstreams = nil
			for _, u := range us {
				i.upstreams = append(i.upstreams, u.Address())
			}
		},
	})
	i.ok(i.conf.Start(t.Context()))
	i.s = New(Options{
		DB: st.DB, Log: log, Lists: i.lists, DNSConf: i.conf, Devices: i.devices, Behaviour: i.engine,
		Incidents: i.tracker, Updates: update.New(update.Options{DB: st.DB, Log: log}),
		Identify: identify.NewService(identify.Options{DB: st.DB, Log: log}),
	})
	return i
}

func (i *instance) ok(err error) {
	i.t.Helper()
	if err != nil {
		i.t.Fatal(err)
	}
}

func (i *instance) exec(query string, args ...any) {
	i.t.Helper()
	if _, err := i.st.DB.ExecContext(i.t.Context(), query, args...); err != nil {
		i.t.Fatalf("%s: %v", query, err)
	}
}

func (i *instance) number(query string, args ...any) (n int64) {
	i.t.Helper()
	if err := i.st.DB.QueryRowContext(i.t.Context(), query, args...).Scan(&n); err != nil {
		i.t.Fatalf("%s: %v", query, err)
	}
	return n
}

func (i *instance) resolve(ip netip.Addr) int64 {
	i.t.Helper()
	id, err := i.devices.Resolve(i.t.Context(), ip, now)
	i.ok(err)
	return id
}

func (i *instance) add(n lists.NewList) int64 {
	i.t.Helper()
	l, err := i.lists.Add(i.t.Context(), n)
	i.ok(err)
	return l.ID
}

func (i *instance) policy(name string) int64 {
	i.t.Helper()
	p, err := i.lists.AddPolicy(i.t.Context(), name)
	i.ok(err)
	return p.ID
}

func (i *instance) export() Document {
	i.t.Helper()
	d, err := i.s.Export(i.t.Context())
	i.ok(err)
	return d
}

func (i *instance) restore(d Document) Report {
	i.t.Helper()
	r, err := i.s.Restore(i.t.Context(), d)
	i.ok(err)
	return r
}

func text(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// carried is d as it arrives after a download and an upload.
func carried(t *testing.T, d Document) Document {
	t.Helper()
	var out Document
	if err := json.Unmarshal([]byte(text(t, d)), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (i *instance) same(want Document) {
	i.t.Helper()
	if got, want := text(i.t, i.export()), text(i.t, want); got != want {
		i.t.Errorf("exported:\n%s\nwant:\n%s", got, want)
	}
}

// entry is the first catalogue list whose class is threat, or is not.
func entry(t *testing.T, threat bool) string {
	t.Helper()
	es := catalog.Entries()
	i := slices.IndexFunc(es, func(e catalog.Entry) bool { return (e.Class == filter.Threat) == threat })
	if i < 0 {
		t.Fatal("no such list in the catalogue")
	}
	return es[i].ID
}

func (i *instance) catalogue(id string) int64 {
	i.t.Helper()
	return i.number(`SELECT id FROM list WHERE catalog_id = ?`, id)
}

// furnish gives an instance something in every section.
func (i *instance) furnish() {
	i.t.Helper()
	ctx := i.t.Context()
	i.ok(i.lists.SetEnabled(ctx, i.catalogue(entry(i.t, true)), true))
	i.ok(i.lists.SetEnabled(ctx, i.catalogue(entry(i.t, false)), true))
	i.add(lists.NewList{URL: paid, Class: filter.Threat})
	pasted := i.add(lists.NewList{Name: "Mine", Content: "games.example\nchat.example", Class: filter.Nuisance})
	i.add(lists.NewList{Name: "Mine", Content: "second.example", Class: filter.Nuisance})
	off := i.add(lists.NewList{Name: "Off", Content: "off.example", Class: filter.Allow})
	i.ok(i.lists.SetEnabled(ctx, off, false))
	i.ok(i.lists.SetRule(ctx, 0, "good.example", store.ActionAllow))
	i.ok(i.lists.SetRule(ctx, 0, "bad.example", store.ActionBlock))
	kids := i.policy("Kids")
	i.ok(i.lists.SetPolicyList(ctx, filter.DefaultPolicy, pasted, false))
	i.ok(i.lists.SetRule(ctx, kids, "school.example", store.ActionAllow))
	i.ok(i.lists.SetRule(ctx, kids, "videos.example", store.ActionBlock))
	i.ok(i.lists.RenamePolicy(ctx, filter.DefaultPolicy, "Family"))
	i.ok(i.lists.SetPolicySafeSearch(ctx, filter.DefaultPolicy, nil, new(safesearch.YouTubeModerate)))
	i.ok(i.lists.SetPolicySafeSearch(ctx, kids, new(true), new(safesearch.YouTubeStrict)))

	i.macs[kid] = macKid
	i.ok(i.devices.SetPolicy(ctx, i.resolve(kid), kids))
	i.ok(i.devices.Rename(ctx, i.resolve(tv), "Telly"))
	i.resolve(netip.MustParseAddr("192.168.1.30")) // carries nothing

	_, err := i.conf.AddRewrite(ctx, "nas.example", "192.168.1.2")
	i.ok(err)
	_, err = i.conf.AddUpstream(ctx, doh)
	i.ok(err)
	_, err = i.conf.AddUpstream(ctx, "tls://192.0.2.9")
	i.ok(err)
	us, err := i.conf.Upstreams(ctx)
	i.ok(err)
	i.ok(i.conf.OrderUpstreams(ctx, []int64{us[2].ID, us[1].ID, us[0].ID}))
	i.ok(i.conf.SetSettings(ctx, dnsconf.Settings{
		RateLimit: 7, RateLimitExempt: []netip.Prefix{netip.MustParsePrefix("192.168.9.0/24")}, CacheSize: 123,
		CacheMinTTL: 5 * time.Second, CacheMaxTTL: 77 * time.Second, CacheOptimistic: false,
		KeepQueries: 3 * 24 * time.Hour, KeepHistory: 15 * 24 * time.Hour, RebindProtection: true,
	}))
	i.ok(i.engine.SetSettings(ctx, behaviour.Settings{Sensitivity: behaviour.High, DigestHour: 0}))
	_, err = i.tracker.AddChannel(ctx, "phone", channel)
	i.ok(err)
	off2, err := i.tracker.AddChannel(ctx, "mail", channel)
	i.ok(err)
	i.ok(i.tracker.SetChannelEnabled(ctx, off2.ID, false))
}

func (i *instance) wantBlocked(client netip.Addr, name string, want bool) {
	i.t.Helper()
	if v := i.filter.Match(i.devices.Policy(client), name); v.Blocked != want {
		i.t.Errorf("%s for %s = %+v, want blocked %v", name, client, v, want)
	}
}

func TestRoundTrip_emptyInstance(t *testing.T) {
	from := newInstance(t, key)
	from.furnish()
	d := from.export()
	from.same(d)

	to := newInstance(t, key)
	nothing := Report{[]string{}, []string{}, []string{}, []string{}, []string{}}
	if r := to.restore(carried(t, d)); !reflect.DeepEqual(r, nothing) {
		t.Errorf("report = %+v", r)
	}
	to.same(d)

	// What runs follows, before any device asked.
	to.macs[kid] = macKid
	to.wantBlocked(kid, "games.example", true)
	to.wantBlocked(kid, "videos.example", true)
	to.wantBlocked(tv, "games.example", false)
	to.wantBlocked(tv, "second.example", true)
	to.wantBlocked(tv, "bad.example", true)
	if want := []string{"tls://192.0.2.9:853", doh, seeded + ":53"}; !slices.Equal(to.upstreams, want) {
		t.Errorf("upstreams handed on = %q, want %q", to.upstreams, want)
	}
	if !reflect.DeepEqual(to.settings, from.settings) || len(to.rewrites) != 1 {
		t.Errorf("handed on: settings %+v, rewrites %+v", to.settings, to.rewrites)
	}
	if want := (map[int64]safesearch.Choice{
		filter.DefaultPolicy:   {YouTube: safesearch.YouTubeModerate},
		to.devices.Policy(kid): {Search: true, YouTube: safesearch.YouTubeStrict},
	}); !maps.Equal(to.safe, want) {
		t.Errorf("safe search handed on = %+v, want %+v", to.safe, want)
	}
	if n := to.number(`SELECT count(*) FROM device`); n != 2 {
		t.Errorf("%d devices, want the 2 of the file", n)
	}
	if id := to.resolve(kid); to.number(`SELECT policy_id FROM device WHERE id = ?`, id) == filter.DefaultPolicy {
		t.Error("the device lost its policy when it asked")
	}

	// Once more changes nothing.
	to.restore(d)
	to.same(d)
}

// Switched off it must not come back on: devices would be asked again, and their answers go to the model.
func TestRestore_autoIdentify(t *testing.T) {
	from, to := newInstance(t, key), newInstance(t, key)
	from.ok(from.s.opt.Identify.SetEnabled(t.Context(), false))
	older := newInstance(t, key).export()
	older.AutoIdentify = nil
	for _, d := range []Document{from.export(), older} {
		to.restore(carried(t, d))
		if on, err := to.s.opt.Identify.Enabled(t.Context()); err != nil || on {
			t.Errorf("enabled = %v, %v after the restore, want off", on, err)
		}
	}
}

// Switched off it must not come back on: GitHub would see the address again.
func TestRestore_updateCheck(t *testing.T) {
	from, to := newInstance(t, key), newInstance(t, key)
	from.ok(from.s.opt.Updates.SetEnabled(t.Context(), false))
	to.restore(carried(t, from.export()))
	on := func() bool {
		t.Helper()
		s, err := to.s.opt.Updates.State(t.Context())
		to.ok(err)
		return s.Enabled
	}
	if on() {
		t.Error("the restore switched it on")
	}
	older := newInstance(t, key).export()
	older.UpdateCheck = nil
	to.restore(carried(t, older))
	if on() {
		t.Error("a file without it switched it on")
	}
}

// Where the backup comes from the tablet was known by its MAC, here only by its address.
func TestRestore_whereNoMACIsVisible(t *testing.T) {
	from := newInstance(t, key)
	from.macs[tv] = "aa:00:00:00:00:01"
	id := from.resolve(tv)
	from.ok(from.devices.Rename(t.Context(), id, "Tablet"))
	from.ok(from.devices.SetPolicy(t.Context(), id, from.policy("Kids")))

	to := newInstance(t, key)
	here := to.resolve(tv)
	if r := to.restore(carried(t, from.export())); len(r.SkippedDevices) != 0 {
		t.Errorf("report = %+v", r)
	}
	kids := to.number(`SELECT id FROM policy WHERE name = 'Kids'`)
	if got := to.devices.Policy(tv); got != kids {
		t.Errorf("policy = %d, want %d", got, kids)
	}
	if to.number(`SELECT count(*) FROM device`) != 1 ||
		to.number(`SELECT count(*) FROM device WHERE id = ? AND name = 'Tablet' AND mac IS NULL`, here) != 1 {
		t.Errorf("devices = %+v", to.export().Devices)
	}
}

func TestRestore_otherKey(t *testing.T) {
	from := newInstance(t, key)
	from.furnish()
	to := newInstance(t, newKey)
	_, err := to.tracker.AddChannel(t.Context(), "old", channel)
	to.ok(err)
	d := from.export()
	if r := to.restore(d); !slices.Equal(r.SkippedChannels, []string{"mail", "phone"}) {
		t.Errorf("report = %+v", r)
	}
	d.Channels = []incident.ChannelBackup{}
	to.same(d)
}

func TestRestore_usedInstance(t *testing.T) {
	from := newInstance(t, key)
	from.furnish()
	d := from.export()

	to := newInstance(t, key)
	ctx := t.Context()
	goneList := to.add(lists.NewList{URL: "https://gone.example/x.txt", Class: filter.Nuisance})
	keptList := to.add(lists.NewList{URL: paid, Name: "Old name", Class: filter.Nuisance})
	last := to.number(`SELECT CAST(value AS INTEGER) FROM setting WHERE key = 'last_list_id'`)
	to.ok(to.lists.SetRule(ctx, 0, "own.example", store.ActionAllow))
	extra, kids := to.policy("Extra"), to.policy("Kids")
	_, err := to.lists.SetPolicyPause(ctx, extra, 60)
	to.ok(err)
	_, err = to.conf.AddUpstream(ctx, "192.0.2.77")
	to.ok(err)
	_, err = to.conf.AddRewrite(ctx, "own.example", "192.168.1.3")
	to.ok(err)
	guest := netip.MustParseAddr("192.168.1.40")
	guestID, tvID := to.resolve(guest), to.resolve(tv)
	to.ok(to.devices.Rename(ctx, guestID, "Guest"))
	to.ok(to.devices.SetPolicy(ctx, guestID, extra))
	phone, err := to.tracker.AddChannel(ctx, "phone", channel)
	to.ok(err)
	_, err = to.tracker.AddChannel(ctx, "old", channel)
	to.ok(err)
	to.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, duration_ms)
		VALUES (1, ?, '192.168.1.40', 'x.example', 1, 'blocked', 0, 0, ?, 1)`, guestID, goneList)
	to.exec(`INSERT INTO incident (id, device_id, indicator, list_id, class, state, count, first_seen, last_seen)
		VALUES (1, ?, 'x.example', ?, 'threat', 'open', 1, 1, 1)`, guestID, goneList)
	to.exec(`INSERT INTO delivery (incident_id, kind, channel_id, title, body, state, created_at, next_at)
		VALUES (1, 'incident', ?, '', '', 'sent', 1, 1)`, phone.ID)
	to.exec(`INSERT INTO setting (key, value) VALUES ('password_hash', 'mine')`)

	to.restore(carried(t, d))

	// The guest is observed, not configured: it stays, with its name, in the default policy.
	got := to.export()
	i := slices.IndexFunc(got.Devices, func(b device.Backup) bool { return b.Name == "Guest" })
	if i < 0 || got.Devices[i].Policy != "Family" {
		t.Fatalf("devices = %+v", got.Devices)
	}
	got.Devices = slices.Delete(got.Devices, i, i+1)
	if got, want := text(t, got), text(t, d); got != want {
		t.Errorf("exported:\n%s\nwant:\n%s", got, want)
	}
	if to.devices.Policy(guest) != filter.DefaultPolicy {
		t.Error("the guest still counts as one of a deleted policy")
	}
	if to.resolve(tv) != tvID {
		t.Error("the TV became another device")
	}
	if until, ok := to.pauses[extra]; !ok || !until.IsZero() {
		t.Error("the pause of the deleted policy is still kept")
	}
	if to.number(`SELECT id FROM policy WHERE name = 'Kids'`) != kids {
		t.Error("Kids has another id")
	}

	for what, query := range map[string]string{
		"query log": `SELECT count(*) FROM query`, "incident": `SELECT count(*) FROM incident WHERE state = 'open'`,
		"delivery": `SELECT count(*) FROM delivery`, "password": `SELECT count(*) FROM setting WHERE value = 'mine'`,
	} {
		if n := to.number(query); n != 1 {
			t.Errorf("%s: %d rows, want 1", what, n)
		}
	}
	if id := to.number(`SELECT id FROM list WHERE url = ?`, paid); id != keptList {
		t.Errorf("the kept list has id %d, had %d", id, keptList)
	}
	if id := to.number(`SELECT min(id) FROM list WHERE content IS NOT NULL`); id <= last {
		t.Errorf("a new list has id %d, up to %d were given", id, last)
	}
}

func TestRestore_invalid(t *testing.T) {
	from := newInstance(t, key)
	from.furnish()
	valid := from.export()

	to := newInstance(t, key)
	to.ok(to.lists.SetRule(t.Context(), 0, "own.example", store.ActionAllow))
	to.exec(`INSERT INTO setting (key, value) VALUES ('password_hash', 'mine')`)
	before := to.dump()
	for _, c := range []struct {
		change func(d *Document)
		want   string // names the entry
	}{
		{func(d *Document) { d.Version = 0 }, "version 0 is unknown, this server reads versions 1 to 3"},
		{func(d *Document) { d.Version = 4 }, "version 4 is unknown, this server reads versions 1 to 3"},
		{func(d *Document) { d.Lists = nil }, "lists"},
		{func(d *Document) { d.Lists.Catalogue[1].Enabled = nil }, "catalogue list 2"},
		{func(d *Document) { d.Lists.Own[0].URL = "ftp://s3cret.example/s3cret" }, `own list 1`},
		{func(d *Document) { d.Lists.Own = append(d.Lists.Own, d.Lists.Own[len(d.Lists.Own)-1]) }, `own list 5`},
		{func(d *Document) { d.Lists.Own[1].Content = "" }, `own list 2 "Mine"`},
		{func(d *Document) { d.Lists.Allow[0] = "no domain" }, "no domain"},
		{func(d *Document) { d.Lists.Block = nil }, "block"},
		{func(d *Document) { d.Lists.Policies[1].Name = "Family" }, `profile 2 "Family"`},
		{func(d *Document) { d.Lists.Policies[0].Default = false }, "profiles: "},
		{func(d *Document) { d.Lists.Policies = nil }, "profiles"},
		{func(d *Document) { d.Lists.Policies[1].Default = true }, "default"},
		{func(d *Document) { d.Lists.Policies[1].Lists[0].CatalogID = "nope" }, `profile 2 "Kids": invalid input: its list 1`},
		{func(d *Document) { d.Lists.Policies[0].SafeSearch = nil }, `profile 1 "Family": invalid input: allow`},
		{func(d *Document) { d.Lists.Policies[1].YouTube = nil }, `profile 2 "Kids": invalid input: allow`},
		{func(d *Document) { *d.Lists.Policies[1].YouTube = "x" }, `profile 2 "Kids": invalid input: the YouTube level`},
		{func(d *Document) { d.DNS.Rewrites[0].Answer = "192.168.1.400" }, `rewrite 1 "nas.example"`},
		{func(d *Document) { d.DNS.Rewrites = append(d.DNS.Rewrites, d.DNS.Rewrites[0]) }, "rewrite 2"},
		{func(d *Document) { *d.DNS.Settings.CacheMaxTTL = 1 << 62 }, "maximum TTL"},
		{func(d *Document) { d.DNS.Settings.CacheOptimistic = nil }, "cacheOptimistic"},
		{func(d *Document) { d.DNS.Upstreams[1] = "https://dns.example/s3cret" }, "upstream 2"},
		{func(d *Document) { d.DNS.Upstreams[0] = d.DNS.Upstreams[1] }, "upstream 2"},
		{func(d *Document) { d.DNS.Upstreams = []string{} }, "upstreams"},
		{func(d *Document) { *d.Behaviour.DigestHour = 24 }, "digest hour 24"},
		{func(d *Document) { d.Behaviour.RDAP = nil }, "rdap"},
		{func(d *Document) { d.Devices = nil }, "devices"},
		{func(d *Document) { d.Devices[0].Policy = "Nobody" }, `device 1 "Telly"`},
		{func(d *Document) { d.Devices[1].MAC = "x" }, "device 2"},
		{func(d *Document) { d.Channels[1].Name = "mail" }, `channel 2 "mail"`},
		{func(d *Document) { d.Channels[0].URLEnc = "%" }, `channel 1 "mail"`},
	} {
		d := carried(t, valid)
		c.change(&d)
		_, err := to.s.Restore(t.Context(), d)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("error = %v, want one that names %q and no secret", err, c.want)
		}
		if after := to.dump(); after != before {
			t.Fatalf("%s: changed the database from\n%s\nto\n%s", c.want, before, after)
		}
	}
	to.restore(valid) // or the cases prove nothing
}

// A document of version 1 knows no safe search: its profiles get it off, also where it is on here.
func TestRestore_version1(t *testing.T) {
	from := newInstance(t, key)
	from.furnish()
	d := carried(t, from.export())
	d.Version = 1
	for n := range d.Lists.Policies {
		d.Lists.Policies[n].SafeSearch, d.Lists.Policies[n].YouTube, d.Lists.Policies[n].KeepDNS = nil, nil, nil
	}

	to := newInstance(t, key)
	to.furnish()
	to.restore(d)

	want := carried(t, from.export())
	for n := range want.Lists.Policies {
		want.Lists.Policies[n].SafeSearch = new(false)
		want.Lists.Policies[n].YouTube = new(safesearch.YouTubeOff)
	}
	to.same(want)
	for id, c := range to.safe {
		if c != (safesearch.Choice{}) {
			t.Errorf("safe search handed on for policy %d = %+v, want it off", id, c)
		}
	}
}

// A document of version 2 calls the class of the lists against ads and trackers "ads", at the lists and in the profiles.
func TestRestore_version2(t *testing.T) {
	from := newInstance(t, key)
	from.furnish()
	want := from.export()
	file := text(t, want)
	if want.Version != 3 || !strings.Contains(file, `"nuisance"`) || strings.Contains(file, `"ads"`) {
		t.Fatalf("version %d, exported:\n%s", want.Version, file)
	}
	var d Document
	from.ok(json.Unmarshal([]byte(strings.ReplaceAll(file, `"nuisance"`, `"ads"`)), &d))
	d.Version = 2

	to := newInstance(t, key)
	to.restore(d)
	to.same(want)
	if n := to.number(`SELECT count(*) FROM policy_list u JOIN list l ON l.id = u.list_id JOIN policy p ON p.id = u.policy_id
		WHERE p.name = 'Kids' AND l.content LIKE 'games%' AND l.class = 'nuisance' AND l.enabled = 1`); n != 1 {
		t.Errorf("the pasted list is on in Kids %d times, want once", n)
	}
}

// A fault that shows only while writing takes the sections written before it back.
func TestRestore_oneTransaction(t *testing.T) {
	from := newInstance(t, key)
	from.furnish()
	to := newInstance(t, key)
	to.exec(`CREATE TRIGGER refuse BEFORE INSERT ON channel BEGIN SELECT raise(ABORT, 'no'); END`)
	before := to.dump()
	if _, err := to.s.Restore(t.Context(), from.export()); err == nil {
		t.Fatal("restored")
	}
	if after := to.dump(); after != before {
		t.Errorf("changed the database from\n%s\nto\n%s", before, after)
	}
}

// What cannot be loaded after the commit is reported, and does not keep the rest from following.
func TestRestore_notReloaded(t *testing.T) {
	from := newInstance(t, key)
	from.furnish()
	to := newInstance(t, key)
	d := from.export()
	d.DNS.Upstreams = d.DNS.Upstreams[:1]
	// The channels are written last: the restore itself does not read the upstreams again after them.
	to.exec(`CREATE TRIGGER spoil AFTER INSERT ON channel BEGIN UPDATE upstream SET address = 'spoilt'; END`)
	if r := to.restore(d); !slices.Equal(r.NotReloaded, []string{"dns"}) {
		t.Errorf("report = %+v", r)
	}
	to.wantBlocked(tv, "bad.example", true)
	if !strings.Contains(to.log.String(), "part=dns") {
		t.Errorf("log = %s", &to.log)
	}
}

func TestRestore_unknownCatalogueList(t *testing.T) {
	i := newInstance(t, key)
	i.furnish()
	d := carried(t, i.export())
	d.Lists.Catalogue = append(d.Lists.Catalogue, lists.CatalogueBackup{ID: "from-the-future", Enabled: new(true)})
	d.Lists.Policies[1].Lists = append(d.Lists.Policies[1].Lists, lists.ListRef{CatalogID: "from-the-future"})
	if r := i.restore(d); !slices.Equal(r.SkippedLists, []string{"from-the-future"}) {
		t.Errorf("report = %+v", r)
	}
}

func TestRestore_unknownService(t *testing.T) {
	i := newInstance(t, key)
	i.furnish()
	d := carried(t, i.export())
	p := &d.Lists.Policies[1]
	p.Services = []string{"tiktok", "from-the-future"}
	if r := i.restore(d); !slices.Equal(r.SkippedServices, []string{"from-the-future (" + p.Name + ")"}) {
		t.Errorf("report = %+v", r)
	}
	if got := i.export().Lists.Policies[1].Services; !slices.Equal(got, []string{"tiktok"}) {
		t.Errorf("services = %v", got)
	}
}

func TestExport_noSecretsInTheOpen(t *testing.T) {
	i := newInstance(t, key)
	i.furnish()
	i.exec(`INSERT INTO setting (key, value) VALUES ('password_hash', 'mine')`)
	got := text(t, i.export())
	for _, s := range []string{channel, "ntfy.example", "password_hash", "last_list_id", "seeded", "pause"} {
		if strings.Contains(got, s) {
			t.Errorf("%q is in the file", s)
		}
	}
	if !strings.Contains(got, paid) || !strings.Contains(got, doh) {
		t.Error("a list's or an upstream's URL is not in full")
	}
	i.restore(i.export())
	if strings.Contains(i.log.String(), "s3cret") {
		t.Errorf("log = %s", &i.log)
	}
	if _, err := i.s.Restore(t.Context(), Document{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("an empty document = %v", err)
	}
}

// dump is all rows of the tables a restore writes.
func (i *instance) dump() string {
	i.t.Helper()
	var out strings.Builder
	for _, table := range []string{
		"list", "policy", "policy_list", "rule", "rewrite", "upstream", "setting", "device", "device_addr", "channel",
	} {
		rows, err := i.st.DB.QueryContext(i.t.Context(), `SELECT * FROM `+table+` ORDER BY 1, 2`)
		i.ok(err)
		cols, err := rows.Columns()
		i.ok(err)
		for rows.Next() {
			values := make([]any, len(cols))
			for n := range values {
				values[n] = new(any)
			}
			i.ok(rows.Scan(values...))
			out.WriteString(table)
			for _, v := range values {
				fmt.Fprintf(&out, "|%v", *v.(*any))
			}
			out.WriteString("\n")
		}
		i.ok(rows.Err())
		i.ok(rows.Close())
	}
	return out.String()
}

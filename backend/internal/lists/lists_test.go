package lists

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/catalog"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/services"
	"github.com/trick77/homeguard/internal/store"
)

var (
	ads    = catalog.Entry{ID: "a", Name: "Trackers", Description: "trackers", Class: filter.Nuisance, URL: "https://a.example/a.txt"}
	threat = catalog.Entry{ID: "t", Name: "Bad", Class: filter.Threat, URL: "https://t.example/t.txt"}
)

type fixture struct {
	*Manager
	t   *testing.T
	st  *store.Store
	dir string // the filter's
	log bytes.Buffer

	now    time.Time           // of the pauses
	pauses map[int64]time.Time // as handed on
	safe   map[int64]safesearch.Choice
	keep   map[int64]bool

	services map[int64]services.Choice
}

func (f *fixture) match(name string) filter.Verdict {
	return f.opt.Filter.Match(filter.DefaultPolicy, name)
}

func newFixture(t *testing.T, entries ...catalog.Entry) *fixture {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return newFixtureOn(t, st, entries...)
}

// newFixtureOn is a start on the database of st, with a filter that has no stored copies.
func newFixtureOn(t *testing.T, st *store.Store, entries ...catalog.Entry) *fixture {
	t.Helper()
	f := &fixture{t: t, st: st, dir: t.TempDir(), now: t0, pauses: map[int64]time.Time{}}
	log := slog.New(slog.NewTextHandler(&f.log, nil))
	f.Manager = New(Options{
		DB: st.DB, Log: log, Now: func() time.Time { return f.now },
		OnPolicyPause: func(policy int64, until time.Time) { f.pauses[policy] = until },
		OnSafeSearch:  func(by map[int64]safesearch.Choice) { f.safe = by },
		OnKeepDNS:     func(on map[int64]bool) { f.keep = on },
		OnServices:    func(by map[int64]services.Choice) { f.services = by },
		Filter: filter.New(filter.Options{
			Dir: f.dir, Refresh: time.Hour, Client: http.DefaultClient, Log: slog.New(slog.DiscardHandler),
			OnUpdate: func(s filter.ListState) { f.Updated(s) },
		}),
	})
	f.catalogue(entries...)
	return f
}

func (f *fixture) catalogue(entries ...catalog.Entry) {
	f.entries = func() []catalog.Entry { return entries }
}

func (f *fixture) start() {
	f.t.Helper()
	f.ok(f.Start(f.t.Context()))
}

func (f *fixture) ok(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) lists() []List {
	f.t.Helper()
	ls, err := f.Lists(f.t.Context())
	f.ok(err)
	return ls
}

// summary is one "catalogue id|url|class|enabled" per list.
func (f *fixture) summary() []string {
	f.t.Helper()
	rows, err := readRows(f.t.Context(), f.st.DB)
	f.ok(err)
	var out []string
	for _, r := range rows {
		on := "off"
		if r.enabled {
			on = "on"
		}
		out = append(out, strings.Join([]string{r.catalogID, r.url, string(r.class), on}, "|"))
	}
	return out
}

func (f *fixture) want(want ...string) {
	f.t.Helper()
	if got := f.summary(); !slices.Equal(got, want) {
		f.t.Errorf("lists = %q, want %q", got, want)
	}
}

func TestStart_syncsCatalogue(t *testing.T) {
	f := newFixture(t, ads, threat)
	f.start()
	f.want("a|https://a.example/a.txt|nuisance|off", "t|https://t.example/t.txt|threat|off")
	if n := len(f.opt.Filter.Lists()); n != 0 {
		t.Errorf("the filter uses %d lists nobody switched on", n)
	}

	// t is in use, its URL and class change; a leaves the catalogue unused.
	f.ok(f.SetEnabled(t.Context(), f.lists()[1].ID, true))
	moved := threat
	moved.URL, moved.Class = "https://t.example/new.txt", filter.Nuisance
	f.catalogue(moved)
	f.start()
	f.want("t|https://t.example/new.txt|nuisance|on")

	// Gone from the catalogue but in use: the user's own now.
	f.catalogue(ads)
	f.start()
	f.want("|https://t.example/new.txt|nuisance|on", "a|https://a.example/a.txt|nuisance|off")
	ls := f.lists()
	if ls[0].Name != "Trackers" || ls[1].CatalogID != "" || ls[1].Name != "t.example/new.txt" {
		t.Errorf("lists = %+v", ls)
	}
}

func TestLists_recommendedFirst(t *testing.T) {
	second := catalog.Entry{ID: "s", Name: "Second", Class: filter.Nuisance, URL: "https://s.example/s.txt", Recommended: true}
	third := catalog.Entry{ID: "h", Name: "Third", Class: filter.Threat, URL: "https://h.example/h.txt", Recommended: true}
	f := newFixture(t, ads, second, threat, third)
	f.start()
	_, err := f.Add(t.Context(), NewList{Content: "own.example", Name: "Own", Class: filter.Nuisance})
	f.ok(err)
	var got []string
	for _, l := range f.lists() {
		got = append(got, l.Name)
	}
	if want := []string{"Second", "Third", "Trackers", "Bad", "Own"}; !slices.Equal(got, want) {
		t.Errorf("lists = %q, want %q", got, want)
	}
}

func TestStart_urlsMoveBetweenLists(t *testing.T) {
	f := newFixture(t, ads, threat)
	f.start()
	for _, u := range []string{"https://own.example/x.txt", "https://own.example/y.txt"} {
		_, err := f.Add(t.Context(), NewList{URL: u, Class: filter.Nuisance})
		f.ok(err)
	}
	a, b := ads, threat
	a.URL, b.URL = threat.URL, ads.URL // swapped
	c := catalog.Entry{ID: "c", Class: filter.Threat, URL: "https://own.example/x.txt"}
	f.catalogue(a, b, c)
	f.start()
	f.want("a|https://t.example/t.txt|nuisance|off", "t|https://a.example/a.txt|threat|off",
		"c|https://own.example/x.txt|threat|on", "|https://own.example/y.txt|nuisance|on")

	a.URL = "https://own.example/y.txt"
	f.catalogue(a, b, c)
	f.start()
	f.want("a|https://own.example/y.txt|nuisance|on", "t|https://a.example/a.txt|threat|off",
		"c|https://own.example/x.txt|threat|on")
}

// storeCopy puts content where the filter finds the last good copy of a list.
func (f *fixture) storeCopy(url, content string) {
	f.t.Helper()
	sum := sha256.Sum256([]byte(url))
	f.ok(os.WriteFile(filepath.Join(f.dir, "list-"+hex.EncodeToString(sum[:8])+".txt"), []byte(content), 0o600))
}

// A list that moved goes on blocking from its last good copy, and counts as old as that is.
func TestStart_movedListKeepsItsCopy(t *testing.T) {
	f := newFixture(t, threat)
	f.start()
	f.storeCopy(threat.URL, "||bad.example^\n")
	f.ok(f.SetEnabled(t.Context(), f.lists()[0].ID, true))
	before := f.lists()[0]
	if before.Rules != 1 || before.UpdatedAt.IsZero() {
		t.Fatalf("list = %+v, want the stored copy in use", before)
	}

	moved := threat
	moved.URL = "https://new.example/t.txt"
	f.catalogue(moved)
	f.start()
	if v := f.match("bad.example"); !v.Blocked {
		t.Errorf("verdict = %+v, want blocked", v)
	}
	rows, err := readRows(t.Context(), f.st.DB)
	f.ok(err)
	if r := rows[0]; r.url != moved.URL || r.rules != 1 || r.updated == nil || *r.updated != before.UpdatedAt.UnixMilli() {
		t.Errorf("row = %+v, want the new URL with the rules and the age of the copy", r)
	}
}

func TestStart_swappedURLsKeepTheirOwnCopies(t *testing.T) {
	f := newFixture(t, ads, threat)
	f.start()
	f.storeCopy(ads.URL, "||ad.example^\n")
	f.ok(f.SetEnabled(t.Context(), f.lists()[1].ID, true))
	a, b := ads, threat
	a.URL, b.URL = threat.URL, ads.URL
	f.catalogue(a, b)
	f.start()
	if v := f.match("ad.example"); !v.Blocked {
		t.Errorf("verdict = %+v, want blocked by the copy of the URL", v)
	}
}

// dohEntry is the built-in catalogue's list of resolvers, before is the catalogue without it.
func dohEntry(t *testing.T) (doh catalog.Entry, before []catalog.Entry) {
	t.Helper()
	before = catalog.Entries()
	i := slices.IndexFunc(before, func(e catalog.Entry) bool { return e.ID == "hagezi-doh" })
	if i < 0 || before[i].Class != filter.Resolvers {
		t.Fatal("no such list of resolvers in the catalogue")
	}
	return before[i], slices.Delete(slices.Clone(before), i, i+1)
}

// A blocking list the owner had before the catalogue did goes on blocking when the catalogue's does not.
func TestStart_keepsAnOwnListOfAnotherKind(t *testing.T) {
	doh, before := dohEntry(t)
	f := newFixture(t, before...)
	f.start()
	kids := f.addPolicy("Kids")
	f.storeCopy(doh.URL, "||doh.example^")
	l, err := f.Add(t.Context(), NewList{URL: doh.URL, Name: "Mine", Class: filter.Nuisance})
	f.ok(err)
	f.ok(f.SetPolicyList(t.Context(), kids.ID, l.ID, true))
	f.ok(f.SetPolicyList(t.Context(), filter.DefaultPolicy, l.ID, false))

	f.entries = catalog.Entries
	for range 2 {
		f.start()
		if got := f.byID(l.ID); got.CatalogID != "" || got.Class != filter.Nuisance || got.Name != "Mine" {
			t.Errorf("own list = %+v", got)
		}
		f.wantUsed(l.ID, true, kids.ID)
		f.wantBlocked(kids.ID, "doh.example", true)
		f.wantBlocked(filter.DefaultPolicy, "doh.example", false)
		if slices.ContainsFunc(f.lists(), func(l List) bool { return l.CatalogID == doh.ID }) {
			t.Error("the catalogue's is there too")
		}
	}

	f.ok(f.Remove(t.Context(), l.ID))
	f.start()
	f.wantUsed(f.idOf(doh.URL), false)
	if got := f.byID(f.idOf(doh.URL)); got.CatalogID != doh.ID || got.Class != filter.Resolvers {
		t.Errorf("the catalogue's = %+v", got)
	}
}

// An own list of the entry's very class is adopted. Entries whose new URL an own list of another kind holds give way.
func TestStart_ownListsAndOtherClasses(t *testing.T) {
	const x, y, z = "https://own.example/x.txt", "https://own.example/y.txt", "https://own.example/z.txt"
	off := catalog.Entry{ID: "off", Class: filter.Resolvers, URL: "https://off.example/o.txt"}
	on := catalog.Entry{ID: "on", Class: filter.Engines, URL: "https://on.example/o.txt"}
	f := newFixture(t, off, on)
	f.start()
	f.ok(f.SetEnabled(t.Context(), f.idOf(on.URL), true))
	for _, n := range []NewList{
		{URL: x, Class: filter.Resolvers}, {URL: y, Class: filter.Nuisance}, {URL: z, Class: filter.Threat},
	} {
		_, err := f.Add(t.Context(), n)
		f.ok(err)
	}
	// One takes over the URL another has to keep.
	next := catalog.Entry{ID: "next", Class: filter.Nuisance, URL: on.URL}
	adopts := catalog.Entry{ID: "adopts", Class: filter.Resolvers, URL: x}
	off.URL, on.URL = y, z
	f.catalogue(next, off, on, adopts)
	for range 2 {
		f.start()
		f.want("|https://on.example/o.txt|engines|on", "adopts|"+x+"|resolvers|on", "|"+y+"|nuisance|on", "|"+z+"|threat|on")
	}
}

func TestStart_loadsTheOwnRulesAgain(t *testing.T) {
	f := newFixture(t, ads)
	f.start()
	f.setRules(everyPolicy, store.ActionBlock, "bad.example", "both.example")
	f.setRules(everyPolicy, store.ActionAllow, "both.example", "good.example")

	f = newFixtureOn(t, f.st, ads)
	f.start()
	allow, block, err := f.Rules(t.Context())
	f.ok(err)
	if !slices.Equal(allow, []string{"both.example", "good.example"}) || !slices.Equal(block, []string{"bad.example"}) {
		t.Errorf("rules = %q, %q", allow, block)
	}
	if !f.match("bad.example").Blocked || f.match("both.example").Blocked {
		t.Error("the filter does not have the rules")
	}
}

// listServer serves one rule per path: /name blocks name.
func listServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(strings.TrimPrefix(r.URL.Path, "/") + "\n"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *fixture) run() {
	f.t.Helper()
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.opt.Filter.Run(ctx) }()
	f.t.Cleanup(func() { cancel(); <-done })
}

func (f *fixture) byID(id int64) List {
	f.t.Helper()
	ls := f.lists()
	i := slices.IndexFunc(ls, func(l List) bool { return l.ID == id })
	if i < 0 {
		f.t.Fatalf("no list %d", id)
	}
	return ls[i]
}

func TestSwitching_reachesTheFilter(t *testing.T) {
	srv := listServer(t)
	f := newFixture(t, catalog.Entry{ID: "s", Name: "Served", Class: filter.Threat, URL: srv.URL + "/bad.example"})
	f.start()
	f.run()
	id := f.lists()[0].ID
	match := f.match

	f.ok(f.SetEnabled(t.Context(), id, true))
	waittest.For(t, "the list to block", func() bool { return match("bad.example").Blocked })
	if v := match("bad.example"); v.ListID != id || v.Class != filter.Threat {
		t.Errorf("verdict = %+v", v)
	}
	// Stored after it blocks.
	waittest.For(t, "the state to be stored", func() bool {
		rows, err := readRows(t.Context(), f.st.DB)
		return err == nil && rows[0].updated != nil && rows[0].rules == 1
	})

	f.ok(f.SetEnabled(t.Context(), id, false))
	if match("bad.example").Blocked || len(f.opt.Filter.Lists()) != 0 {
		t.Error("a list switched off still blocks")
	}
	if l := f.byID(id); l.Enabled || l.Rules != 1 || l.UpdatedAt.IsZero() {
		t.Errorf("a list switched off lost its state: %+v", l)
	}
	if err := f.SetEnabled(t.Context(), 99, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown list: %v", err)
	}
}

func TestReload_storesTheStateOfANewerCopy(t *testing.T) {
	srv := listServer(t)
	f := newFixture(t, catalog.Entry{ID: "s", Class: filter.Threat, URL: srv.URL + "/bad.example"})
	f.start()
	f.run()
	id := f.lists()[0].ID
	f.ok(f.SetEnabled(t.Context(), id, true))
	stored := func() row {
		rows, err := readRows(t.Context(), f.st.DB)
		f.ok(err)
		return rows[0]
	}
	waittest.For(t, "the state to be stored", func() bool { return stored().updated != nil })
	at := *stored().updated

	// updated_at as a restored database has it, as a new one, and later than the copy.
	for _, c := range []struct {
		row         any
		wantUpdated int64
		wantRules   int
	}{{at - 1000, at, 1}, {nil, at, 1}, {at + 1000, at + 1000, 0}} {
		_, err := f.st.DB.ExecContext(t.Context(), `UPDATE list SET updated_at = ?, rules = 0 WHERE id = ?`, c.row, id)
		f.ok(err)
		f.ok(f.Reload(t.Context()))
		if r := stored(); r.updated == nil || *r.updated != c.wantUpdated || r.rules != c.wantRules {
			t.Errorf("row at %v became %+v, want %d with %d rules", c.row, r, c.wantUpdated, c.wantRules)
		}
	}
}

func TestUpdated_persistsFailure(t *testing.T) {
	srv := listServer(t)
	f := newFixture(t)
	f.start()
	l, err := f.Add(t.Context(), NewList{URL: srv.URL + "/broken", Class: filter.Nuisance})
	f.ok(err)
	f.run()
	waittest.For(t, "the error to be stored", func() bool {
		rows, err := readRows(t.Context(), f.st.DB)
		return err == nil && rows[0].err == "HTTP 500" && rows[0].updated == nil
	})
	if got := f.byID(l.ID); got.Error != "HTTP 500" || !got.UpdatedAt.IsZero() {
		t.Errorf("list = %+v", got)
	}

	at := time.UnixMilli(1_800_000_000_000)
	f.Updated(filter.ListState{ID: l.ID, Rules: 7, UpdatedAt: at})
	f.ok(f.SetEnabled(t.Context(), l.ID, false))
	if got := f.byID(l.ID); got.Error != "" || got.Rules != 7 || !got.UpdatedAt.Equal(at) {
		t.Errorf("list = %+v", got)
	}
}

func TestOnThreats(t *testing.T) {
	srv := listServer(t)
	f := newFixture(t)
	calls := 0
	f.opt.OnThreats = func() { calls++ }
	want := func(what string, n int) {
		t.Helper()
		if calls != n {
			t.Errorf("%s: called %d times, want %d", what, calls, n)
		}
		calls = 0
	}
	f.start()
	want("the start", 1)
	f.setRules(everyPolicy, store.ActionAllow, "good.example")
	want("a change", 1)
	if err := f.SetEnabled(t.Context(), 99, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown list: %v", err)
	}
	want("a change that failed", 0)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if err := f.Reload(gone); err == nil {
		t.Error("reloaded without a database")
	}
	want("a reload that failed", 0)

	// Each download as the filter reports it, on this goroutine.
	for _, tc := range []struct {
		name  string
		path  string
		class filter.Class
		want  int
	}{
		{"threat list", "/bad.example", filter.Threat, 1},
		{"failed threat list", "/broken", filter.Threat, 0},
		{"nuisance list", "/ads.example", filter.Nuisance, 0},
	} {
		states := make(chan filter.ListState, 1)
		one := filter.New(filter.Options{
			Dir: t.TempDir(), Refresh: time.Hour, Client: http.DefaultClient, Log: slog.New(slog.DiscardHandler),
			OnUpdate: func(s filter.ListState) { states <- s },
		})
		one.SetLists([]filter.ListSpec{{ID: 1, URL: srv.URL + tc.path, Class: tc.class}})
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); one.Run(ctx) }()
		s := waittest.Recv(t, "the download", states)
		stop()
		waittest.Done(t, "the filter ends", done)
		f.Updated(s)
		want(tc.name, tc.want)
	}
}

func TestShortName(t *testing.T) {
	for in, want := range map[string]string{
		"http://127.0.0.1:18090/threat.txt":          "127.0.0.1:18090/threat.txt",
		"https://me:pw@own.example/k3y/x.txt?key=k3": "own.example/x.txt",
		"https://own.example/":                       "own.example",
		"https://own.example":                        "own.example",
		"http://%zz/x.txt":                           "invalid URL",
	} {
		if got := shortName(in); got != want {
			t.Errorf("shortName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAddRemove(t *testing.T) {
	f := newFixture(t, ads)
	f.start()
	const secret = "https://me:pw@own.example/s3cret/x.txt?key=k3y"
	l, err := f.Add(t.Context(), NewList{URL: " " + secret + " ", Class: filter.Threat})
	f.ok(err)
	if l.URL != "https://own.example/…/x.txt" || l.Name != "own.example/x.txt" || !l.Enabled || l.Class != filter.Threat {
		t.Errorf("added %+v", l)
	}
	if ls := f.opt.Filter.Lists(); len(ls) != 1 || ls[0].ID != l.ID || ls[0].URL != l.URL {
		t.Errorf("filter has %+v", ls)
	}
	if _, err := f.Add(t.Context(), NewList{URL: secret, Class: filter.Nuisance}); !errors.Is(err, ErrExists) {
		t.Errorf("same URL: %v", err)
	}
	for _, u := range []string{
		"", "ftp://own.example/x", "own.example", "http://", "https://:80/s3cret", "http://%zz/s3cret",
	} {
		_, err := f.Add(t.Context(), NewList{URL: u, Class: filter.Nuisance})
		if !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: %v", u, err)
		}
	}
	if _, err := f.Add(t.Context(), NewList{URL: "https://own.example/y", Class: "other"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown class: %v", err)
	}

	f.ok(f.Remove(t.Context(), l.ID))
	if len(f.opt.Filter.Lists()) != 0 {
		t.Error("a removed list is still in use")
	}
	if err := f.Remove(t.Context(), l.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
	if err := f.Remove(t.Context(), f.lists()[0].ID); !errors.Is(err, ErrCatalogue) {
		t.Errorf("catalogue list: %v", err)
	}
	again, err := f.Add(t.Context(), NewList{URL: secret, Class: filter.Nuisance})
	f.ok(err)
	if again.ID <= l.ID {
		t.Errorf("id %d of a removed list given again: its history would be the new one's", again.ID)
	}
}

// addPasted adds a pasted list without a name.
func (f *fixture) addPasted(content string, class filter.Class) List {
	f.t.Helper()
	l, err := f.Add(f.t.Context(), NewList{Content: content, Class: class})
	f.ok(err)
	return l
}

func TestAdd_validates(t *testing.T) {
	f := newFixture(t)
	f.start()
	const u = "https://own.example/s3cret.txt"
	for what, n := range map[string]NewList{
		"both":            {URL: u, Content: "s3cret.example", Class: filter.Nuisance},
		"neither":         {URL: " ", Content: " \n", Class: filter.Nuisance},
		"bad class":       {Content: "s3cret.example", Class: "other"},
		"no class":        {URL: u},
		"no rule":         {Content: "# s3cret\ns3cret line", Class: filter.Allow},
		"too large":       {Content: "s3cret.example\n#" + strings.Repeat("x\n#", maxContentBytes/3), Class: filter.Nuisance},
		"too long a line": {Content: "s3cret.example\n#" + strings.Repeat("x", 1<<20), Class: filter.Nuisance},
		"long name":       {URL: u, Class: filter.Nuisance, Name: strings.Repeat("ü", maxNameRunes+1)},
		"control in name": {URL: u, Class: filter.Nuisance, Name: "a\nb"},
	} {
		if _, err := f.Add(t.Context(), n); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v", what, err)
		}
	}
	f.want()
	l, err := f.Add(t.Context(), NewList{URL: u, Class: filter.Allow, Name: " " + strings.Repeat("ü", maxNameRunes) + " "})
	f.ok(err)
	if l.Class != filter.Allow || l.Pasted || l.Name != strings.Repeat("ü", maxNameRunes) {
		t.Errorf("added %+v", l)
	}
}

func TestPasted(t *testing.T) {
	f := newFixture(t, ads)
	f.start()
	before := time.Now().Truncate(time.Millisecond) // stored in ms
	one := f.addPasted(" ||one.example^\nother.example\n", filter.Nuisance)
	two := f.addPasted("two.example", filter.Threat)
	exc := f.addPasted("x.one.example\ntwo.example", filter.Allow)
	if one.ID == two.ID || !one.Pasted || !one.Enabled || one.URL != "" || one.Rules != 2 || one.Error != "" ||
		one.UpdatedAt.Before(before) {
		t.Errorf("added %+v and %+v", one, two)
	}
	check := func(f *fixture) {
		t.Helper()
		match := f.match
		if v := match("one.example"); !v.Blocked || v.ListID != one.ID {
			t.Errorf("one.example = %+v", v)
		}
		if v := match("x.one.example"); !v.Allowed || v.Class != filter.Allow || v.ListID != exc.ID {
			t.Errorf("x.one.example = %+v", v)
		}
		if v := match("two.example"); !v.Blocked || v.Class != filter.Threat || v.ListID != two.ID {
			t.Errorf("two.example = %+v", v)
		}
		if got := f.byID(one.ID); !reflect.DeepEqual(got, one) {
			t.Errorf("list = %+v, want %+v", got, one)
		}
	}
	check(f)

	// A restart, with an entry new in the catalogue: a pasted row must not pass for an own list with its URL.
	again := newFixtureOn(t, f.st, ads, threat, catalog.Entry{ID: "e", Class: filter.Nuisance})
	again.start()
	check(again)
	if len(again.lists()) != 6 {
		t.Errorf("lists = %+v", again.lists())
	}

	f = again
	f.ok(f.SetEnabled(t.Context(), one.ID, false))
	if f.match("one.example").Blocked {
		t.Error("a list switched off still blocks")
	}
	if got := f.byID(one.ID); got.Rules != 2 || !got.UpdatedAt.Equal(one.UpdatedAt) {
		t.Errorf("a list switched off lost its state: %+v", got)
	}
	f.ok(f.Remove(t.Context(), two.ID))
	if f.match("two.example").Blocked {
		t.Error("a removed list still blocks")
	}
	if l := f.addPasted("three.example", filter.Nuisance); l.ID <= exc.ID {
		t.Errorf("id %d given again", l.ID)
	}
}

func TestSetContent(t *testing.T) {
	f := newFixture(t, ads)
	f.start()
	l := f.addPasted("old.example", filter.Nuisance)
	// As if pasted long ago.
	_, err := f.st.DB.ExecContext(t.Context(), `UPDATE list SET updated_at = 1 WHERE id = ?`, l.ID)
	f.ok(err)
	f.ok(f.SetContent(t.Context(), l.ID, "new.example\n||more.example^\n"))
	match := f.match
	if match("old.example").Blocked || !match("new.example").Blocked || !match("more.example").Blocked {
		t.Error("the filter does not have the new content")
	}
	if got, err := f.Content(t.Context(), l.ID); err != nil || got != "new.example\n||more.example^" {
		t.Errorf("content = %q, %v", got, err)
	}
	if _, err := f.Content(t.Context(), f.lists()[0].ID); !errors.Is(err, ErrInvalid) {
		t.Errorf("content of a list with a URL: %v", err)
	}
	if _, err := f.Content(t.Context(), 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("content of an unknown list: %v", err)
	}
	if got := f.byID(l.ID); got.Rules != 2 || got.UpdatedAt.UnixMilli() <= 1 {
		t.Errorf("list = %+v", got)
	}

	for _, content := range []string{"", "s3cret line", "a.example\n" + strings.Repeat("#s3cret\n", maxContentBytes/8)} {
		err := f.SetContent(t.Context(), l.ID, content)
		if !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%d bytes: %v", len(content), err)
		}
	}
	if err := f.SetContent(t.Context(), f.lists()[0].ID, "x.example"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a list with a URL: %v", err)
	}
	if err := f.SetContent(t.Context(), 99, "x.example"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown list: %v", err)
	}
	if !match("new.example").Blocked {
		t.Error("a refused change reached the list")
	}
}

func TestRename(t *testing.T) {
	f := newFixture(t, ads)
	f.start()
	named, err := f.Add(t.Context(), NewList{URL: "https://own.example/x.txt", Class: filter.Nuisance, Name: "Mine"})
	f.ok(err)
	paste := f.addPasted("x.example", filter.Nuisance)
	derived := fmt.Sprintf("Pasted list %d", paste.ID)
	if named.Name != "Mine" || paste.Name != derived {
		t.Errorf("names = %q, %q", named.Name, paste.Name)
	}
	for _, tc := range []struct {
		id         int64
		name, want string
	}{
		{named.ID, "", "own.example/x.txt"}, {named.ID, " Other ", "Other"},
		{paste.ID, "Notes", "Notes"}, {paste.ID, "", derived},
	} {
		f.ok(f.Rename(t.Context(), tc.id, tc.name))
		if got := f.byID(tc.id).Name; got != tc.want {
			t.Errorf("renamed to %q: %q, want %q", tc.name, got, tc.want)
		}
	}
	if err := f.Rename(t.Context(), f.lists()[0].ID, "x"); !errors.Is(err, ErrCatalogue) {
		t.Errorf("catalogue list: %v", err)
	}
	if err := f.Rename(t.Context(), 99, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown list: %v", err)
	}
	if err := f.Rename(t.Context(), named.ID, "a\x00b"); !errors.Is(err, ErrInvalid) {
		t.Errorf("control character: %v", err)
	}
}

func TestRefresh(t *testing.T) {
	asked := make(chan struct{}, 100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("bad.example\n"))
		asked <- struct{}{}
	}))
	t.Cleanup(srv.Close)
	f := newFixture(t)
	f.start()
	f.run()
	l, err := f.Add(t.Context(), NewList{URL: srv.URL + "/x.txt", Class: filter.Threat})
	f.ok(err)
	waittest.Recv(t, "the first download", asked)
	f.ok(f.Refresh(t.Context(), l.ID))
	waittest.Recv(t, "the download asked for", asked) // the next one is due in an hour

	f.ok(f.SetEnabled(t.Context(), l.ID, false))
	if err := f.Refresh(t.Context(), l.ID); !errors.Is(err, ErrInvalid) {
		t.Errorf("switched off: %v", err)
	}
	if err := f.Refresh(t.Context(), f.addPasted("x.example", filter.Nuisance).ID); !errors.Is(err, ErrInvalid) {
		t.Errorf("pasted: %v", err)
	}
	if err := f.Refresh(t.Context(), 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}

// Switched off, a list keeps its copy for the next time; removed, nothing needs it any more.
func TestRemove_deletesTheStoredCopy(t *testing.T) {
	srv := listServer(t)
	f := newFixture(t)
	f.start()
	l, err := f.Add(t.Context(), NewList{URL: srv.URL + "/bad.example", Class: filter.Nuisance})
	f.ok(err)
	f.run()
	waittest.For(t, "the list to block", func() bool { return f.match("bad.example").Blocked })
	copies := func(want int) {
		t.Helper()
		got, err := filepath.Glob(filepath.Join(f.dir, "list-*.txt"))
		if err != nil || len(got) != want {
			t.Errorf("stored copies = %q, %v, want %d", got, err, want)
		}
	}
	f.ok(f.SetEnabled(t.Context(), l.ID, false))
	copies(1)
	f.ok(f.Remove(t.Context(), l.ID))
	copies(0)
}

// setRules sets one action for some domains, one after the other.
func (f *fixture) setRules(policy int64, action string, domains ...string) {
	f.t.Helper()
	for _, d := range domains {
		f.ok(f.SetRule(f.t.Context(), policy, d, action))
	}
}

// wantRules wants exactly these own domains of every policy.
func (f *fixture) wantRules(allow, block []string) {
	f.t.Helper()
	a, b, err := f.Rules(f.t.Context())
	f.ok(err)
	if a == nil || b == nil || !slices.Equal(a, allow) || !slices.Equal(b, block) {
		f.t.Errorf("rules = %#v, %#v, want %q, %q", a, b, allow, block)
	}
}

func TestSetRule(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.setRules(everyPolicy, store.ActionBlock, "both.example", "bad.example", "bad.example")
	f.wantRules(nil, []string{"bad.example", "both.example"})
	if !f.match("www.both.example").Blocked {
		t.Error("the filter does not have the block")
	}
	f.setRules(everyPolicy, store.ActionAllow, " Good.Example. ", "Both.example.") // the later action counts
	f.wantRules([]string{"both.example", "good.example"}, []string{"bad.example"})
	if v := f.match("www.both.example"); v.Blocked || !v.Allowed {
		t.Errorf("both.example = %+v", v)
	}
	if !f.match("bad.example").Blocked || !f.match("good.example").Allowed {
		t.Error("the filter does not have the rules")
	}

	for what, err := range map[string]error{
		"set no domain":     f.SetRule(t.Context(), everyPolicy, "no domain", store.ActionBlock),
		"set nothing":       f.SetRule(t.Context(), everyPolicy, "", store.ActionBlock),
		"set no action":     f.SetRule(t.Context(), everyPolicy, "bad.example", ""),
		"set other action":  f.SetRule(t.Context(), everyPolicy, "bad.example", "Allow"),
		"remove no domain":  f.RemoveRule(t.Context(), everyPolicy, "no domain", store.ActionBlock),
		"remove the domain": f.RemoveRule(t.Context(), everyPolicy, ".", store.ActionBlock),
		"remove no action":  f.RemoveRule(t.Context(), everyPolicy, "bad.example", ""),
		"remove any action": f.RemoveRule(t.Context(), everyPolicy, "bad.example", "Block"),
	} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want %v", what, err, ErrInvalid)
		}
	}
	f.wantRules([]string{"both.example", "good.example"}, []string{"bad.example"})
}

func TestRemoveRule(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.setRules(everyPolicy, store.ActionBlock, "bad.example", "other.example")
	remove := func(domain, action string) {
		t.Helper()
		f.ok(f.RemoveRule(t.Context(), everyPolicy, domain, action))
	}
	remove("www.bad.example", store.ActionBlock) // covered, but no rule of its own
	f.wantRules(nil, []string{"bad.example", "other.example"})
	remove(" Bad.Example. ", store.ActionBlock)
	f.wantRules(nil, []string{"other.example"})
	if f.match("bad.example").Blocked || !f.match("other.example").Blocked {
		t.Error("the filter missed the removal")
	}
	remove("bad.example", store.ActionBlock) // gone already
	remove("other.example", store.ActionAllow)
	f.wantRules(nil, []string{"other.example"}) // blocked since it was seen as allowed
	if !f.match("other.example").Blocked {
		t.Error("the filter lost the block")
	}
	remove("other.example", store.ActionBlock)
	f.wantRules(nil, nil)
}

// A request cut off in between must not leave the filter behind the database.
func TestChange_survivesCancel(t *testing.T) {
	f := newFixture(t)
	f.start()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f.ok(f.SetRule(ctx, everyPolicy, "bad.example", store.ActionBlock))
	if !f.match("bad.example").Blocked {
		t.Error("the filter missed the change")
	}
}

func TestBuiltInCatalogue(t *testing.T) {
	f := newFixture(t)
	f.entries = catalog.Entries
	f.start()
	ls := f.lists()
	if len(ls) != len(catalog.Entries()) {
		t.Fatalf("%d lists", len(ls))
	}
	for _, e := range catalog.Entries() {
		if !slices.ContainsFunc(ls, func(l List) bool { return l.CatalogID == e.ID && !l.Enabled }) {
			t.Errorf("%s is missing or on: %+v", e.ID, ls)
		}
	}
}

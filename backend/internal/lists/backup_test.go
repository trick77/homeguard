package lists

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/catalog"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/safesearch"
)

func (f *fixture) backup() Backup {
	f.t.Helper()
	tx, err := f.st.DB.BeginTx(f.t.Context(), nil)
	f.ok(err)
	defer func() { _ = tx.Rollback() }()
	b, err := f.Backup(f.t.Context(), tx)
	f.ok(err)
	return b
}

func (f *fixture) restore(b Backup) Restored {
	f.t.Helper()
	c, err := CheckBackup(b)
	f.ok(err)
	tx, err := f.st.DB.BeginTx(f.t.Context(), nil)
	f.ok(err)
	defer func() { _ = tx.Rollback() }()
	r, err := f.RestoreTx(f.t.Context(), tx, c)
	f.ok(err)
	f.ok(tx.Commit())
	f.ok(f.AfterRestore(f.t.Context(), r))
	return r
}

func (f *fixture) wantBackup(want Backup) {
	f.t.Helper()
	if got := f.backup(); !reflect.DeepEqual(got, want) {
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		f.t.Errorf("backup = %s\nwant     %s", g, w)
	}
}

func (f *fixture) idOf(url string) (id int64) {
	f.t.Helper()
	f.ok(f.st.DB.QueryRowContext(f.t.Context(), `SELECT id FROM list WHERE url = ?`, url).Scan(&id))
	return id
}

// policyBackup is a policy without domains and safe search.
func policyBackup(name string, refs ...ListRef) PolicyBackup {
	return PolicyBackup{Name: name, Allow: []string{}, Block: []string{}, Lists: append([]ListRef{}, refs...),
		SafeSearch: new(false), YouTube: new(""), KeepDNS: new(false)}
}

func home(refs ...ListRef) PolicyBackup {
	p := policyBackup("Home", refs...)
	p.Default = true
	return p
}

// The default policy, one that is there and a new one all get the file's.
func TestRestore_safeSearch(t *testing.T) {
	f := newFixture(t)
	f.start()
	kids := f.addPolicy("Kids")
	f.ok(f.SetPolicySafeSearch(t.Context(), kids.ID, nil, new(safesearch.YouTubeStrict)))
	b := Backup{Catalogue: []CatalogueBackup{}, Own: []OwnBackup{}, Allow: []string{}, Block: []string{},
		Policies: []PolicyBackup{home(), policyBackup("Guests"), policyBackup("Kids")}}
	b.Policies[0].SafeSearch, b.Policies[0].YouTube = new(true), new(safesearch.YouTubeModerate)
	b.Policies[1].YouTube = new(safesearch.YouTubeStrict)
	b.Policies[2].SafeSearch = new(true)
	r := f.restore(b)
	f.wantSafe(map[int64]safesearch.Choice{
		filter.DefaultPolicy: {Search: true, YouTube: safesearch.YouTubeModerate},
		r.Policies["Guests"]: {YouTube: safesearch.YouTubeStrict},
		kids.ID:              {Search: true},
	})
	f.wantBackup(b)

	b.Policies = []PolicyBackup{home()}
	f.restore(b)
	f.wantSafe(map[int64]safesearch.Choice{filter.DefaultPolicy: {}})
}

// A file from before the switch has none: that is off, also where it was on.
func TestRestore_keepDNS(t *testing.T) {
	f := newFixture(t)
	f.start()
	kids := f.addPolicy("Kids")
	b := Backup{Catalogue: []CatalogueBackup{}, Own: []OwnBackup{}, Allow: []string{}, Block: []string{},
		Policies: []PolicyBackup{home(), policyBackup("Kids")}}
	b.Policies[1].KeepDNS = new(true)
	f.restore(b)
	f.wantKept(map[int64]bool{filter.DefaultPolicy: false, kids.ID: true})
	f.wantBackup(b)

	raw, err := json.Marshal(b)
	f.ok(err)
	old := strings.NewReplacer(`,"keepDns":true`, "", `,"keepDns":false`, "").Replace(string(raw))
	if strings.Contains(old, "keepDns") {
		t.Fatalf("file = %s", old)
	}
	var before Backup
	f.ok(json.Unmarshal([]byte(old), &before))
	f.restore(before)
	f.wantKept(map[int64]bool{filter.DefaultPolicy: false, kids.ID: false})
}

func TestCheckBackup_safeSearch(t *testing.T) {
	for what, change := range map[string]func(p *PolicyBackup){
		"safeSearch and youtube are all needed": func(p *PolicyBackup) { p.SafeSearch = nil },
		"youtube are all needed":                func(p *PolicyBackup) { p.YouTube = nil },
		"the YouTube level":                     func(p *PolicyBackup) { p.YouTube = new("off") },
	} {
		p := home()
		change(&p)
		_, err := CheckBackup(Backup{Catalogue: []CatalogueBackup{}, Own: []OwnBackup{}, Allow: []string{},
			Block: []string{}, Policies: []PolicyBackup{p}})
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), what) {
			t.Errorf("error = %v, want %q in it", err, what)
		}
	}
}

func TestBackup_namesListsByWhatTheyAre(t *testing.T) {
	f := newFixture(t, ads, threat)
	f.start()
	f.ok(f.SetEnabled(t.Context(), f.idOf(ads.URL), true))
	for _, n := range []NewList{
		{Content: "z.example", Class: filter.Nuisance}, {Content: "a.example", Class: filter.Nuisance},
		{URL: "https://own.example/x.txt", Name: "Own", Class: filter.Threat},
	} {
		_, err := f.Add(t.Context(), n)
		f.ok(err)
	}
	def := policyBackup("Default", ListRef{Class: filter.Nuisance}, ListRef{Class: filter.Nuisance, Number: 2}, ListRef{CatalogID: "a"})
	def.Default = true
	f.wantBackup(Backup{
		Catalogue: []CatalogueBackup{{"a", new(true)}, {"t", new(false)}},
		Own: []OwnBackup{
			{Content: "z.example", Class: filter.Nuisance, Enabled: new(true)},
			{Content: "a.example", Class: filter.Nuisance, Enabled: new(true)},
			{Name: "Own", URL: "https://own.example/x.txt", Class: filter.Threat, Enabled: new(true)},
		},
		Allow: []string{}, Block: []string{},
		Policies: []PolicyBackup{def},
	})
}

// Before version 3 the class nuisance was called ads. Two pasted lists without a name differ by class alone.
func TestUpgradeBackup_class(t *testing.T) {
	file := func(class filter.Class) Backup {
		return Backup{
			Catalogue: []CatalogueBackup{}, Allow: []string{}, Block: []string{},
			Own: []OwnBackup{
				{Content: "ads.example", Class: class, Enabled: new(true)},
				{Content: "bad.example", Class: filter.Threat, Enabled: new(true)},
			},
			Policies: []PolicyBackup{home(), policyBackup("Kids", ListRef{Class: class})},
			Routes: []RouteBackup{{
				Name: "R", Domains: []string{}, Lists: []ListRef{{Class: class}}, Upstreams: []string{"tls://192.0.2.8:853"},
			}},
		}
	}
	for version := 1; version <= 2; version++ {
		old := file("ads")
		b := UpgradeBackup(old, version)
		if !reflect.DeepEqual(old, file("ads")) {
			t.Errorf("version %d: the document became %+v", version, old)
		}
		f := newFixture(t)
		f.start()
		r := f.restore(b)
		f.wantBackup(file(filter.Nuisance))
		f.wantBlocked(r.Policies["Kids"], "ads.example", true)
		f.wantBlocked(filter.DefaultPolicy, "ads.example", false)
	}
	if _, err := CheckBackup(UpgradeBackup(file("ads"), 3)); !errors.Is(err, ErrInvalid) {
		t.Errorf("version 3: error = %v, want ErrInvalid", err)
	}
	unfilled := file("ads")
	unfilled.Policies[0].SafeSearch = nil
	if b := UpgradeBackup(unfilled, 2); b.Policies[0].SafeSearch != nil {
		t.Error("version 2: safe search was filled in, its absence is a fault there")
	}
}

// The names of the policies may have changed places.
func TestRestore_policyNames(t *testing.T) {
	f := newFixture(t, ads)
	f.start()
	old := f.addPolicy("Home")
	b := Backup{
		Catalogue: []CatalogueBackup{}, Own: []OwnBackup{}, Allow: []string{}, Block: []string{},
		Policies: []PolicyBackup{home(), policyBackup("Default")},
	}
	b.Policies[1].Block = []string{"x.example"}
	r := f.restore(b)
	b.Catalogue = []CatalogueBackup{{"a", new(false)}}
	f.wantBackup(b)
	if id := r.Policies["Default"]; r.Policies["Home"] != filter.DefaultPolicy || id <= old.ID {
		t.Errorf("policies = %v, want Home as the default one and Default under a new id", r.Policies)
	}
	f.wantBlocked(r.Policies["Default"], "x.example", true)
	f.wantBlocked(filter.DefaultPolicy, "x.example", false)
}

// A catalogue differs between versions: a list changes its class, or an own one is in it by now.
func TestRestore_otherCatalogue(t *testing.T) {
	was, own := threat, ads
	was.Class, was.ID, was.URL = filter.Nuisance, "was-threat", "https://w.example/w.txt"
	own.ID, own.URL = "was-own", "https://own.example/key/x.txt"
	f := newFixture(t, was, threat, own)
	f.start()
	kids := f.addPolicy("Kids")
	f.restore(Backup{
		Catalogue: []CatalogueBackup{{was.ID, new(true)}, {threat.ID, new(true)}},
		Own:       []OwnBackup{{URL: own.URL, Name: "Mine", Class: filter.Nuisance, Enabled: new(true)}},
		Allow:     []string{}, Block: []string{},
		Policies: []PolicyBackup{
			home(ListRef{CatalogID: threat.ID}),
			policyBackup("Kids", ListRef{URL: own.URL}),
		},
	})
	f.wantUsed(f.idOf(was.URL), true, filter.DefaultPolicy, kids.ID)
	f.wantUsed(f.idOf(threat.URL), true)
	f.wantUsed(f.idOf(own.URL), true, kids.ID)
	if n := len(f.lists()); n != 3 {
		t.Errorf("%d lists, want the catalogue's 3", n)
	}
}

// Lists of resolvers and search engines come back on or off as they were, in no policy.
func TestRestore_ownSwitchClasses(t *testing.T) {
	doh := catalog.Entry{ID: "doh", Class: filter.Resolvers, URL: "https://d.example/d.txt"}
	engines := catalog.Entry{ID: "engines", Class: filter.Engines, URL: "https://e.example/e.txt"}
	f := newFixture(t, doh, engines)
	f.start()
	f.ok(f.SetEnabled(t.Context(), f.idOf(doh.URL), true))
	f.addPasted("search.example", filter.Engines)
	f.ok(f.SetEnabled(t.Context(), f.addPasted("off.example", filter.Resolvers).ID, false))
	_, err := f.Add(t.Context(), NewList{URL: "https://own.example/x.txt", Class: filter.Resolvers})
	f.ok(err)
	b := f.backup()

	again := newFixture(t, doh, engines)
	again.start()
	again.ok(again.SetEnabled(t.Context(), again.idOf(engines.URL), true)) // off in the file
	again.restore(b)
	again.wantBackup(b)
	again.wantUsed(again.idOf(doh.URL), true)
	again.wantUsed(again.idOf(engines.URL), false)
	if v := again.opt.Filter.Listed(filter.Engines, "search.example"); !v.Blocked {
		t.Errorf("search.example = %+v", v)
	}
	if v := again.opt.Filter.Listed(filter.Resolvers, "off.example"); v.Blocked {
		t.Errorf("off.example = %+v", v)
	}

	b.Policies[0].Lists = []ListRef{{Class: filter.Engines}}
	if _, err := CheckBackup(b); !errors.Is(err, ErrInvalid) {
		t.Errorf("one in a policy: %v", err)
	}
}

// The file's own blocking list goes before a catalogue list of its URL that blocks nothing. Without it the catalogue's
// comes back at once.
func TestRestore_ownListOfAnotherKind(t *testing.T) {
	doh, before := dohEntry(t)
	old := newFixture(t, before...)
	old.start()
	old.addPolicy("Kids")
	_, err := old.Add(t.Context(), NewList{URL: doh.URL, Name: "Mine", Class: filter.Nuisance})
	old.ok(err)
	file := old.backup()

	f := newFixture(t, catalog.Entries()...)
	f.start()
	plain := f.backup()
	f.storeCopy(doh.URL, "||doh.example^")
	f.ok(f.SetEnabled(t.Context(), f.idOf(doh.URL), true))
	on := f.backup()
	for range 2 {
		r := f.restore(file)
		f.wantBackup(file)
		if len(r.Skipped) != 0 {
			t.Errorf("skipped %q", r.Skipped)
		}
		f.wantUsed(f.idOf(doh.URL), true, filter.DefaultPolicy)
		f.wantBlocked(filter.DefaultPolicy, "doh.example", true)
		f.wantBlocked(r.Policies["Kids"], "doh.example", false)
		f.start()
		f.wantBackup(file)
	}

	for _, b := range []Backup{on, plain} {
		f.restore(file)
		if r := f.restore(b); len(r.Skipped) != 0 {
			t.Errorf("skipped %q", r.Skipped)
		}
		f.wantBackup(b)
	}

	// Both in one file, from a version that had the entry elsewhere: the own one stays, the other is reported.
	both := file
	both.Catalogue = on.Catalogue
	r := f.restore(both)
	f.wantBackup(file)
	if !reflect.DeepEqual(r.Skipped, []string{doh.ID}) {
		t.Errorf("skipped %q, want %s", r.Skipped, doh.ID)
	}
}

func TestRestore_ownLists(t *testing.T) {
	f := newFixture(t)
	f.start()
	const gone = "https://gone.example/x.txt"
	for _, n := range []NewList{
		{URL: gone, Class: filter.Nuisance}, {Name: "Mine", Content: "old.example", Class: filter.Nuisance},
		{Name: "Same", Content: "same.example", Class: filter.Nuisance},
	} {
		_, err := f.Add(t.Context(), n)
		f.ok(err)
	}
	f.exec(`UPDATE list SET updated_at = 1`)
	sum := sha256.Sum256([]byte(gone))
	stored := filepath.Join(f.dir, "list-"+hex.EncodeToString(sum[:8])+".txt") // as the filter names it
	f.ok(os.WriteFile(stored, []byte("ads.example"), 0o600))
	mine, same := f.lists()[1].ID, f.lists()[2].ID
	f.restore(Backup{
		Catalogue: []CatalogueBackup{}, Allow: []string{}, Block: []string{},
		Own: []OwnBackup{
			{Name: "Mine", Content: "new.example\nnewer.example", Class: filter.Nuisance, Enabled: new(true)},
			{Name: "Same", Content: "same.example", Class: filter.Nuisance, Enabled: new(true)},
			{Name: "Mine", Content: "threat.example", Class: filter.Threat, Enabled: new(true)},
		},
		Policies: []PolicyBackup{home(ListRef{Name: "Mine", Class: filter.Nuisance}, ListRef{Name: "Same", Class: filter.Nuisance})},
	})
	ls := f.lists()
	if len(ls) != 3 || ls[0].ID != mine || ls[0].Rules != 2 || ls[0].UpdatedAt.UnixMilli() == 1 ||
		ls[1].ID != same || ls[1].UpdatedAt.UnixMilli() != 1 || ls[2].Class != filter.Threat {
		t.Errorf("lists = %+v", ls)
	}
	f.wantBlocked(filter.DefaultPolicy, "new.example", true)
	f.wantBlocked(filter.DefaultPolicy, "old.example", false)
	if _, err := os.Stat(stored); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the copy of the removed list: %v, want it gone", err)
	}
}

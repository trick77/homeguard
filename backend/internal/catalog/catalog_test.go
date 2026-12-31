package catalog

import (
	"net/url"
	"regexp"
	"testing"

	"github.com/trick77/homeguard/internal/filter"
)

var kebab = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func TestEntries(t *testing.T) {
	ids, urls := map[string]bool{}, map[string]bool{}
	recommended := map[filter.Class]int{}
	for _, e := range Entries() {
		if !kebab.MatchString(e.ID) || ids[e.ID] {
			t.Errorf("id %q is malformed or taken", e.ID)
		}
		if u, err := url.Parse(e.URL); err != nil || u.Scheme != "https" || u.Host == "" || urls[e.URL] {
			t.Errorf("%s: URL %q is not https or taken", e.ID, e.URL)
		}
		ids[e.ID], urls[e.URL] = true, true
		switch e.Class {
		case filter.Nuisance, filter.Threat:
		case filter.Resolvers, filter.Engines:
			if e.Recommended {
				t.Errorf("%s: only a list that blocks by itself is recommended", e.ID)
			}
		default:
			t.Errorf("%s: class %q", e.ID, e.Class)
		}
		if e.Name == "" || e.Description == "" {
			t.Errorf("%s: name or description is missing", e.ID)
		}
		if e.Recommended {
			recommended[e.Class]++
		}
	}
	for _, c := range []filter.Class{filter.Nuisance, filter.Threat} {
		if recommended[c] == 0 {
			t.Errorf("no recommended list of class %s", c)
		}
	}
}

func TestEntries_theCallerMayChangeTheResult(t *testing.T) {
	Entries()[0].ID = "changed"
	if Entries()[0].ID == "changed" {
		t.Error("a caller changed the catalogue")
	}
}

package httpapi

import (
	"net/http"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
)

type listBody struct {
	ID          int64        `json:"id"`
	CatalogID   *string      `json:"catalogId"` // null: the user's own
	Name        string       `json:"name"`
	Description string       `json:"description"`
	URL         string       `json:"url"`
	Class       filter.Class `json:"class"`
	Enabled     bool         `json:"enabled"`
	Recommended bool         `json:"recommended"`
	Rules       int          `json:"rules"`
	UpdatedAt   *time.Time   `json:"updatedAt"` // null: never loaded
	Error       string       `json:"error"`
}

func newListBody(l lists.List) listBody {
	b := listBody{
		ID: l.ID, Name: l.Name, Description: l.Description, URL: l.URL, Class: l.Class, Enabled: l.Enabled,
		Recommended: l.Recommended, Rules: l.Rules, UpdatedAt: optional(l.UpdatedAt), Error: l.Error,
	}
	if l.CatalogID != "" {
		b.CatalogID = &l.CatalogID
	}
	return b
}

type listsBody struct {
	Lists []listBody `json:"lists"`
}

func (a api) lists(w http.ResponseWriter, r *http.Request) error {
	ls, err := a.Lists.Lists(r.Context())
	if err != nil {
		return err
	}
	b := listsBody{Lists: make([]listBody, 0, len(ls))}
	for _, l := range ls {
		b.Lists = append(b.Lists, newListBody(l))
	}
	return ok(w, b)
}

type addListBody struct {
	URL   string       `json:"url"`
	Class filter.Class `json:"class"`
}

func (a api) addList(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[addListBody](w, r)
	if err != nil {
		return err
	}
	l, err := a.Lists.Add(r.Context(), lists.NewList{URL: b.URL, Class: b.Class})
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusCreated, newListBody(l))
	return nil
}

func (a api) switchList(w http.ResponseWriter, r *http.Request) error {
	id, on, err := decodeSwitch(w, r)
	if err != nil {
		return err
	}
	return done(w, a.Lists.SetEnabled(r.Context(), id, on))
}

func (a api) removeList(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Lists.Remove(r.Context(), id))
}

type rulesBody struct {
	Allow []string `json:"allow"`
	Block []string `json:"block"`
}

func (a api) rules(w http.ResponseWriter, r *http.Request) error {
	allow, block, err := a.Lists.Rules(r.Context())
	if err != nil {
		return err
	}
	return ok(w, rulesBody{Allow: allow, Block: block})
}

func (a api) setRules(w http.ResponseWriter, r *http.Request) error {
	b, err := decodeUpTo[rulesBody](w, r, maxRulesBody)
	if err != nil {
		return err
	}
	if b.Allow == nil || b.Block == nil {
		// Both are replaced: a missing one would delete its rules.
		return badRequest("allow and block are both needed")
	}
	return done(w, a.Lists.SetRules(r.Context(), b.Allow, b.Block))
}

type lookupBody struct {
	Domain  string       `json:"domain"`
	Blocked bool         `json:"blocked"`
	Rule    string       `json:"rule"`
	Source  string       `json:"source"` // "allow", "block" or the list's name
	Class   filter.Class `json:"class"`  // "" unless a list blocked it
}

func (a api) lookup(w http.ResponseWriter, r *http.Request) error {
	d := filter.Normalize(r.URL.Query().Get("domain"))
	if !filter.ValidName(d) {
		return badRequest("not a domain")
	}
	v := a.Filter.Match(d)
	b := lookupBody{Domain: d, Blocked: v.Blocked, Rule: v.Rule, Source: v.Source}
	if v.Blocked {
		b.Class = v.Class
	}
	if v.ListID != 0 {
		names, err := a.listNames(r.Context())
		if err != nil {
			return err
		}
		if n, known := names[v.ListID]; known { // removed meanwhile: its URL has to do
			b.Source = n
		}
	}
	return ok(w, b)
}

package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/owndns"
	"github.com/trick77/homeguard/internal/querylog"
	"github.com/trick77/homeguard/internal/store"
)

type listBody struct {
	ID          int64        `json:"id"`
	CatalogID   *string      `json:"catalogId"` // null: the user's own
	Name        string       `json:"name"`
	Description string       `json:"description"`
	URL         string       `json:"url"`    // "" for a pasted list
	Pasted      bool         `json:"pasted"` // its content is at /content
	Class       filter.Class `json:"class"`
	Enabled     bool         `json:"enabled"`  // a nuisance or allow list: in at least one policy
	Policies    []int64      `json:"policies"` // ids of those that use it; [] for one of any other class
	Routes      []string     `json:"routes"`   // the names of the DNS routes that use it
	Recommended bool         `json:"recommended"`
	Rules       int          `json:"rules"`
	UpdatedAt   *time.Time   `json:"updatedAt"`   // null: never loaded
	PublishedAt *time.Time   `json:"publishedAt"` // null: not in use, or the list does not say
	Error       string       `json:"error"`
}

func newListBody(l lists.List) listBody {
	b := listBody{
		ID: l.ID, Name: l.Name, Description: l.Description, URL: l.URL, Pasted: l.Pasted, Class: l.Class,
		Enabled: l.Enabled, Policies: l.Policies, Routes: []string{}, Recommended: l.Recommended, Rules: l.Rules,
		UpdatedAt: optional(l.UpdatedAt), PublishedAt: optional(l.PublishedAt), Error: l.Error,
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
	rs, err := a.Lists.Routes(r.Context())
	if err != nil {
		return err
	}
	b := listsBody{Lists: make([]listBody, 0, len(ls))}
	for _, l := range ls {
		lb := newListBody(l)
		for _, route := range rs {
			if slices.Contains(route.Lists, l.ID) {
				lb.Routes = append(lb.Routes, route.Name)
			}
		}
		b.Lists = append(b.Lists, lb)
	}
	return ok(w, b)
}

type addListBody struct {
	URL     string       `json:"url"` // this or content
	Content string       `json:"content"`
	Name    string       `json:"name"` // "" for a derived one
	Class   filter.Class `json:"class"`
	Unused  bool         `json:"unused"` // in no profile: it is meant for a DNS route
}

func (a api) addList(w http.ResponseWriter, r *http.Request) error {
	b, err := decodeUpTo[addListBody](w, r, maxListBody)
	if err != nil {
		return err
	}
	l, err := a.Lists.Add(r.Context(), lists.NewList(b))
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusCreated, newListBody(l))
	return nil
}

type changeListBody struct { // a missing one stays as it is
	Enabled *bool   `json:"enabled"`
	Name    *string `json:"name"`
	Content *string `json:"content"`
}

func (a api) changeList(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	b, err := decodeUpTo[changeListBody](w, r, maxListBody)
	if err != nil {
		return err
	}
	if b.Enabled == nil && b.Name == nil && b.Content == nil {
		return badRequest("enabled, name or content is needed")
	}
	// One after the other, not in one transaction: the content first, it is refused most easily.
	if b.Content != nil {
		if err := a.Lists.SetContent(r.Context(), id, *b.Content); err != nil {
			return err
		}
	}
	if b.Name != nil {
		if err := a.Lists.Rename(r.Context(), id, *b.Name); err != nil {
			return err
		}
	}
	if b.Enabled != nil {
		if err := a.Lists.SetEnabled(r.Context(), id, *b.Enabled); err != nil {
			return err
		}
	}
	return done(w, nil)
}

type listContentBody struct {
	Content string `json:"content"`
}

func (a api) listContent(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	content, err := a.Lists.Content(r.Context(), id)
	if err != nil {
		return err
	}
	return ok(w, listContentBody{Content: content})
}

// refreshList does not wait for the download: its result shows in updatedAt and error of GET /lists.
func (a api) refreshList(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Lists.Refresh(r.Context(), id))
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

// everyPolicy is the policy of a rule that counts for all of them, as package lists takes it.
const everyPolicy = 0

type setRuleBody struct {
	Action string `json:"action"` // allow or block
}

func (a api) setRule(w http.ResponseWriter, r *http.Request) error {
	return a.writeRule(w, r, everyPolicy)
}

func (a api) removeRule(w http.ResponseWriter, r *http.Request) error {
	return a.dropRule(w, r, everyPolicy)
}

// dropRule removes the {domain} of the path from a policy, as long as it still has the ?action=.
func (a api) dropRule(w http.ResponseWriter, r *http.Request, policy int64) error {
	return done(w, a.Lists.RemoveRule(r.Context(), policy, r.PathValue("domain"), r.URL.Query().Get("action")))
}

// writeRule sets the {domain} of the path in a policy. An allow also closes the open incidents it settles and corrects
// the statistics.
func (a api) writeRule(w http.ResponseWriter, r *http.Request, policy int64) error {
	b, err := decode[setRuleBody](w, r)
	if err != nil {
		return err
	}
	domain := r.PathValue("domain")
	if err := a.Lists.SetRule(r.Context(), policy, domain, b.Action); err != nil {
		return err
	}
	if b.Action != store.ActionAllow {
		return done(w, nil)
	}
	domain = filter.Normalize(domain)
	// Without the client: with the page closed meanwhile the rule stands, and so must what follows from it.
	ctx := context.WithoutCancel(r.Context())
	return done(w, errors.Join(a.Incidents.NameAllowed(ctx, domain), a.falsePositive(ctx, domain)))
}

// syncTimeout is for a log that no longer runs, at the end of the process.
const syncTimeout = 15 * time.Second

// falsePositive has the statistics no longer count a name as blocked that the owner just allowed.
func (a api) falsePositive(ctx context.Context, domain string) error {
	sctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	if err := a.SyncLog(sctx); err != nil {
		return fmt.Errorf("wait for the query log: %w", err)
	}
	if err := querylog.FalsePositive(ctx, a.DB, domain, a.Now()); err != nil {
		return err
	}
	for _, t := range a.topLists {
		t.forget()
	}
	return nil
}

type lookupBody struct {
	Domain  string       `json:"domain"`
	Blocked bool         `json:"blocked"`
	Rule    string       `json:"rule"`
	Source  string       `json:"source"` // "allow", "block" or the list's name
	Class   filter.Class `json:"class"`  // "" unless a list blocked it
	// Rewrite holds the owner's own answers, which come before all of the above.
	Rewrite []string `json:"rewrite"`
	// RewriteTarget is the verdict on the name in Rewrite, which the lists still apply to; null without one.
	RewriteTarget *targetBody `json:"rewriteTarget"`
	// SafeSearch counts only without a rewrite and unless Blocked; null when it does nothing.
	SafeSearch *safeSearchLookup `json:"safeSearch"`
	// KeepDNS is the resolver's host the policy's "DNS stays here" refuses the name for, and KeepDNSName whose it is,
	// or the domain of a list's rule and the list's name. Both count only without a rewrite and unless Blocked, but
	// before SafeSearch; "" for none.
	KeepDNS     string `json:"keepDns,omitempty"`
	KeepDNSName string `json:"keepDnsName,omitempty"`
	KeepDNSList bool   `json:"keepDnsList,omitempty"` // the two are a list's
	// Service is the one of the policy's blocked services the name belongs to. It counts only without a rewrite and
	// unless Blocked, but before SafeSearch; missing for none.
	Service *serviceLookup `json:"service,omitempty"`
	// Route is the name of the DNS route whose resolvers are asked for the name, if anybody is: a rewrite and every block
	// come first. Missing for none.
	Route string `json:"route,omitempty"`
}

type targetBody struct { // as in lookupBody
	Blocked bool         `json:"blocked"`
	Rule    string       `json:"rule"`
	Source  string       `json:"source"`
	Class   filter.Class `json:"class"`
}

func (a api) lookup(w http.ResponseWriter, r *http.Request) error {
	d := filter.Normalize(r.URL.Query().Get("domain"))
	if !filter.ValidName(d) {
		return badRequest("not a domain")
	}
	policy, err := a.queryPolicy(r)
	if err != nil {
		return err
	}
	v, err := a.verdict(r.Context(), policy, d)
	if err != nil {
		return err
	}
	b := lookupBody{
		Domain: d, Blocked: v.Blocked, Rule: v.Rule, Source: v.Source, Class: v.Class, Rewrite: []string{},
		Service: a.lookupService(policy, d),
	}
	if b.KeepDNS, b.KeepDNSName, b.KeepDNSList, err = a.lookupKeepDNS(r.Context(), policy, d); err != nil {
		return err
	}
	if b.SafeSearch, err = a.lookupSafeSearch(r.Context(), policy, d); err != nil {
		return err
	}
	if id := a.Proxy.LookupRoute(d); id != 0 {
		names, err := a.routeNames(r.Context())
		if err != nil {
			return err
		}
		b.Route = names[id]
	}
	for _, rw := range a.Proxy.LookupRewrite(d) {
		b.Rewrite = append(b.Rewrite, rw.Answer)
		if _, err := netip.ParseAddr(rw.Answer); err == nil {
			continue
		}
		t, err := a.verdict(r.Context(), policy, rw.Answer)
		if err != nil {
			return err
		}
		b.RewriteTarget = &t
	}
	return ok(w, b)
}

// lookupKeepDNS returns the resolver's host a normalized name is refused for by the policy's "DNS stays here", and whose
// it is, or with byList the domain of a list's rule and the list's name; both "" when it is not refused, or when the
// owner allows the name.
func (a api) lookupKeepDNS(
	ctx context.Context, policy int64, name string,
) (host, provider string, byList bool, err error) {
	p, host, known := owndns.Find(name)
	var listed filter.Verdict
	if !known {
		listed = a.Filter.Listed(filter.Resolvers, name)
	}
	if !known && !listed.Blocked || a.ownAllows(policy, name) {
		return "", "", false, nil
	}
	ps, err := a.Lists.Policies(ctx)
	if err != nil {
		return "", "", false, err
	}
	if !slices.ContainsFunc(ps, func(p lists.Policy) bool { return p.ID == policy && p.KeepDNS }) {
		return "", "", false, nil
	}
	if known {
		return host, p.Name, false, nil
	}
	provider, err = a.sourceOf(ctx, listed)
	return listed.Rule, provider, true, err
}

// ownAllows reports whether an allow domain of the owner's covers a normalized name. The filter's own source: in an
// answer it may be the name of a list, which could be "allow" too.
func (a api) ownAllows(policy int64, name string) bool {
	v := a.Filter.Match(policy, name)
	return v.Allowed && v.Source == "allow"
}

// sourceOf is v.Source, or the name of the list v comes from.
func (a api) sourceOf(ctx context.Context, v filter.Verdict) (string, error) {
	if v.ListID == 0 {
		return v.Source, nil
	}
	names, err := a.listNames(ctx)
	if err != nil {
		return "", err
	}
	if n, known := names[v.ListID]; known {
		return n, nil
	}
	return v.Source, nil // removed meanwhile: its URL has to do
}

// verdict is what the filter says about a normalized name for the devices of a policy.
func (a api) verdict(ctx context.Context, policy int64, name string) (targetBody, error) {
	v := a.Filter.Match(policy, name)
	source, err := a.sourceOf(ctx, v)
	if err != nil {
		return targetBody{}, err
	}
	b := targetBody{Blocked: v.Blocked, Rule: v.Rule, Source: source}
	if v.Blocked {
		b.Class = v.Class
	}
	return b, nil
}

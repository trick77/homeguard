package lists

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/trick77/homeguard/internal/catalog"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/services"
)

// Backup is what a backup holds of the lists, the own domains and the policies. A nil slice or pointer is a part that is
// missing in the file, which is a fault unless it says otherwise: taken for an empty one it would delete what is there.
type Backup struct {
	Catalogue []CatalogueBackup `json:"catalogue"` // by id
	Own       []OwnBackup       `json:"own"`
	Allow     []string          `json:"allow"` // for every policy
	Block     []string          `json:"block"`
	Policies  []PolicyBackup    `json:"policies"` // the default one first, then by name
	// Routes are in the order they are looked at. They may be missing, for none: older files do not have them.
	Routes []RouteBackup `json:"routes,omitempty"`
}

// RouteBackup is one DNS route.
type RouteBackup struct {
	Name      string    `json:"name"`
	Domains   []string  `json:"domains"`
	Lists     []ListRef `json:"lists"`
	Upstreams []string  `json:"upstreams"` // full addresses in the order they are asked
}

// CatalogueBackup is one list of the catalogue.
type CatalogueBackup struct {
	ID      string `json:"id"`
	Enabled *bool  `json:"enabled"` // a nuisance or allow list: in at least one policy
}

// OwnBackup is one list of the owner's own: URL, in full, or Content.
type OwnBackup struct {
	Name    string       `json:"name"`
	URL     string       `json:"url,omitempty"`
	Content string       `json:"content,omitempty"`
	Class   filter.Class `json:"class"`
	Enabled *bool        `json:"enabled"` // as in CatalogueBackup
}

// PolicyBackup is one policy.
type PolicyBackup struct {
	Name       string    `json:"name"`
	Default    bool      `json:"default"`
	Allow      []string  `json:"allow"`
	Block      []string  `json:"block"`
	Lists      []ListRef `json:"lists"`
	SafeSearch *bool     `json:"safeSearch"`
	YouTube    *string   `json:"youtube"`           // as Policy.YouTube
	KeepDNS    *bool     `json:"keepDns,omitempty"` // nil is off, no fault: older files lack it
	// Services and FreeTimes are as in Policy; nil is none, no fault: older files lack them. A service this version does
	// not know is left out on a restore.
	Services  []string          `json:"services,omitempty"`
	FreeTimes services.Schedule `json:"freeTimes,omitempty"`
}

// UpgradeBackup returns b, from a document of the given version, in the terms of the current one and with what that
// version did not have filled in. b itself stays as it is.
func UpgradeBackup(b Backup, version int) Backup {
	if version >= 3 {
		return b
	}
	b.Own = slices.Clone(b.Own)
	for i := range b.Own {
		b.Own[i].Class = upgradeClass(b.Own[i].Class)
	}
	b.Policies = slices.Clone(b.Policies)
	for i := range b.Policies {
		p := &b.Policies[i]
		p.Lists = upgradeRefs(p.Lists)
		if version > 1 {
			continue
		}
		if p.SafeSearch == nil {
			p.SafeSearch = new(false)
		}
		if p.YouTube == nil {
			p.YouTube = new(safesearch.YouTubeOff)
		}
	}
	b.Routes = slices.Clone(b.Routes)
	for i := range b.Routes {
		b.Routes[i].Lists = upgradeRefs(b.Routes[i].Lists)
	}
	return b
}

func upgradeRefs(refs []ListRef) []ListRef {
	refs = slices.Clone(refs)
	for i := range refs {
		refs[i].Class = upgradeClass(refs[i].Class)
	}
	return refs
}

// upgradeClass translates a class of a document before version 3.
func upgradeClass(c filter.Class) filter.Class {
	if c == "ads" {
		return filter.Nuisance
	}
	return c
}

// ListRef names a list within the file: a catalogue list by CatalogID, an own one by URL, a pasted one by Name and Class.
type ListRef struct {
	CatalogID string       `json:"catalogId,omitempty"`
	URL       string       `json:"url,omitempty"`
	Name      string       `json:"name,omitempty"`
	Class     filter.Class `json:"class,omitempty"`
	Number    int          `json:"number,omitempty"` // 2 for the second pasted one of the same name and class, and so on
}

func (r ListRef) compare(o ListRef) int {
	return cmp.Or(cmp.Compare(r.CatalogID, o.CatalogID), cmp.Compare(r.URL, o.URL), cmp.Compare(r.Name, o.Name),
		cmp.Compare(r.Class, o.Class), cmp.Compare(r.Number, o.Number))
}

// refs hands out the ListRef of one list after the other; their order numbers pasted ones of the same name and class.
type refs map[ListRef]int

func (n refs) of(r row) ListRef {
	switch {
	case r.catalogID != "":
		return ListRef{CatalogID: r.catalogID}
	case !r.pasted:
		return ListRef{URL: r.url}
	}
	ref := ListRef{Name: r.name, Class: r.class}
	n[ref]++
	if n[ref] > 1 {
		ref.Number = n[ref]
	}
	return ref
}

// Backup reads the lists, the own domains and the policies in tx. No id of the database is in it, nor does the order
// tell of one.
func (m *Manager) Backup(ctx context.Context, tx *sql.Tx) (Backup, error) {
	rows, err := readRows(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	contents, err := allContents(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	domains, err := readRules(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	b := Backup{Catalogue: []CatalogueBackup{}, Own: []OwnBackup{}}
	b.Allow, b.Block = domains[everyPolicy].both()

	number, byID := refs{}, make(map[int64]ListRef, len(rows))
	for _, r := range rows {
		byID[r.id] = number.of(r)
	}
	slices.SortFunc(rows, func(x, y row) int { return byID[x.id].compare(byID[y.id]) })
	for _, r := range rows {
		if r.catalogID != "" {
			b.Catalogue = append(b.Catalogue, CatalogueBackup{ID: r.catalogID, Enabled: &r.enabled})
			continue
		}
		b.Own = append(b.Own, OwnBackup{
			Name: r.name, URL: r.url, Content: contents[r.id], Class: r.class, Enabled: &r.enabled,
		})
	}

	used, err := readUses(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	ids, err := policyIDs(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	chosen, err := readServices(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	for name, id := range ids {
		var safeSearch, keepDNS bool
		var youTube string
		if err := tx.QueryRowContext(ctx, `SELECT safe_search, youtube, keep_dns FROM policy WHERE id = ?`, id).
			Scan(&safeSearch, &youTube, &keepDNS); err != nil {
			return Backup{}, fmt.Errorf("read a policy's switches: %w", err)
		}
		p := PolicyBackup{
			Name: name, Default: id == filter.DefaultPolicy, Lists: []ListRef{},
			SafeSearch: &safeSearch, YouTube: &youTube, KeepDNS: &keepDNS,
			Services: chosen[id].Blocked, FreeTimes: chosen[id].Free,
		}
		p.Allow, p.Block = domains[id].both()
		for _, u := range used {
			if u.policy == id {
				p.Lists = append(p.Lists, byID[u.list])
			}
		}
		slices.SortFunc(p.Lists, ListRef.compare)
		b.Policies = append(b.Policies, p)
	}
	slices.SortFunc(b.Policies, func(x, y PolicyBackup) int {
		if x.Default != y.Default {
			if x.Default {
				return -1
			}
			return 1
		}
		return cmp.Compare(x.Name, y.Name)
	})
	routes, err := readRoutes(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	for _, r := range routes {
		rb := RouteBackup{Name: r.Name, Domains: r.Domains, Lists: []ListRef{}, Upstreams: []string{}}
		for _, id := range r.Lists {
			// An own one may have been an entry of the catalogue, of another class by then: a restore refuses it.
			if ref := byID[id]; ref.CatalogID != "" || ref.Class == filter.Nuisance {
				rb.Lists = append(rb.Lists, ref)
			}
		}
		slices.SortFunc(rb.Lists, ListRef.compare)
		for _, u := range r.Upstreams {
			rb.Upstreams = append(rb.Upstreams, u.Address())
		}
		b.Routes = append(b.Routes, rb)
	}
	return b, nil
}

// allContents is the content of every pasted list, in use or not, by id.
func allContents(ctx context.Context, tx *sql.Tx) (map[int64]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, content FROM list WHERE content IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("read pasted lists: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[int64]string)
	for rows.Next() {
		var id int64
		var content string
		if err := rows.Scan(&id, &content); err != nil {
			return nil, fmt.Errorf("read pasted lists: %w", err)
		}
		out[id] = content
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read pasted lists: %w", err)
	}
	return out, nil
}

// policyIDs is the id of every policy by name.
func policyIDs(ctx context.Context, tx *sql.Tx) (map[string]int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name FROM policy`)
	if err != nil {
		return nil, fmt.Errorf("read policies: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]int64)
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, fmt.Errorf("read policies: %w", err)
		}
		out[name] = id
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read policies: %w", err)
	}
	return out, nil
}

// CheckedBackup is a Backup that can be restored, in the form it is stored in.
type CheckedBackup struct {
	catalogue    map[string]bool // whether it is on, by id
	own          []ownList
	allow, block []string
	policies     []PolicyBackup
	unknown      []string // as in Restored.SkippedServices
	routes       []checkedRoute
}

// checkedRoute is a route whose lists are still named as in the file.
type checkedRoute struct {
	Route
	refs []ListRef
}

type ownList struct {
	row
	ref     ListRef
	content string
}

// HasPolicy reports whether the backup has a policy of this name.
func (c CheckedBackup) HasPolicy(name string) bool {
	return slices.ContainsFunc(c.policies, func(p PolicyBackup) bool { return p.Name == name })
}

// CheckBackup applies the rules a new list, a rule and a policy have to follow. Its error names the entry, by its place
// and the name it has in the file, and never quotes a URL or a content.
func CheckBackup(b Backup) (CheckedBackup, error) {
	if b.Catalogue == nil || b.Own == nil || b.Allow == nil || b.Block == nil || b.Policies == nil {
		return CheckedBackup{}, fmt.Errorf("lists: %w: catalogue, own, allow, block and profiles are all needed", ErrInvalid)
	}
	c := CheckedBackup{catalogue: make(map[string]bool, len(b.Catalogue))}
	known := make(map[ListRef]filter.Class) // "" for the catalogue's: its class is not in the file
	for i, l := range b.Catalogue {
		_, twice := c.catalogue[l.ID]
		if l.ID == "" || l.Enabled == nil || twice {
			return c, fmt.Errorf("catalogue list %d %.80q: %w: it needs an id of its own, and enabled", i+1, l.ID, ErrInvalid)
		}
		c.catalogue[l.ID] = *l.Enabled
		known[ListRef{CatalogID: l.ID}] = ""
	}
	number := refs{}
	for i, l := range b.Own {
		o, err := checkOwn(l)
		if err == nil {
			o.ref = number.of(o.row)
			if _, twice := known[o.ref]; twice {
				err = fmt.Errorf("%w: its URL is there twice", ErrInvalid)
			}
		}
		if err != nil {
			return c, fmt.Errorf("own list %d %.80q: %w", i+1, l.Name, err)
		}
		known[o.ref] = o.class
		c.own = append(c.own, o)
	}
	var err error
	if c.allow, err = normalize(b.Allow); err != nil {
		return c, fmt.Errorf("allowed domains: %w", err)
	}
	if c.block, err = normalize(b.Block); err != nil {
		return c, fmt.Errorf("blocked domains: %w", err)
	}
	if len(b.Policies) > maxPolicies {
		return c, fmt.Errorf("profiles: %w: there can be no more than %d profiles", ErrInvalid, maxPolicies)
	}
	defaults := 0
	for i, p := range b.Policies {
		q, err := checkPolicy(p, known)
		if err == nil && c.HasPolicy(q.Name) {
			err = fmt.Errorf("%w: its name is there twice", ErrInvalid)
		}
		if err != nil {
			return c, fmt.Errorf("profile %d %.80q: %w", i+1, p.Name, err)
		}
		if q.Default {
			defaults++
		}
		c.policies = append(c.policies, q)
		for _, id := range p.Services {
			if !services.Known(id) {
				c.unknown = append(c.unknown, fmt.Sprintf("%.80s (%s)", id, q.Name))
			}
		}
	}
	if defaults != 1 {
		return c, fmt.Errorf("profiles: %w: exactly one is the default", ErrInvalid)
	}
	c.routes, err = checkRoutes(b.Routes, known)
	return c, err
}

// checkRoutes asks no resolver: a restore has to work without internet.
func checkRoutes(rs []RouteBackup, known map[ListRef]filter.Class) ([]checkedRoute, error) {
	if len(rs) > maxRoutes {
		return nil, fmt.Errorf("DNS routes: %w: there can be no more than %d", ErrInvalid, maxRoutes)
	}
	var out []checkedRoute
	for i, b := range rs {
		r, err := checkRouteBackup(b, known)
		if err == nil && slices.ContainsFunc(out, func(o checkedRoute) bool { return o.Name == r.Name }) {
			err = fmt.Errorf("%w: its name is there twice", ErrInvalid)
		}
		if err != nil {
			return nil, fmt.Errorf("DNS route %d %.80q: %w", i+1, b.Name, err)
		}
		out = append(out, r)
	}
	return out, nil
}

func checkRouteBackup(b RouteBackup, known map[ListRef]filter.Class) (checkedRoute, error) {
	n := NewRoute{Name: b.Name, Domains: b.Domains}
	for i, ref := range b.Lists {
		class, ok := known[ref]
		if !ok {
			return checkedRoute{}, fmt.Errorf("%w: its list %d is not in the file", ErrInvalid, i+1)
		}
		if class != "" && class != filter.Nuisance { // that of the catalogue's is not known here
			return checkedRoute{}, fmt.Errorf("%w: its list %d is not of the class nuisance", ErrInvalid, i+1)
		}
	}
	for _, address := range b.Upstreams {
		n.Upstreams = append(n.Upstreams, NewRouteUpstream{Address: address})
	}
	r, err := checkRouteContent(n) // an earlier restore may have left it without any list
	if err != nil {
		return checkedRoute{}, err
	}
	r.Upstreams, err = checkRouteUpstreams(n.Upstreams, nil)
	return checkedRoute{Route: r, refs: b.Lists}, err
}

func checkOwn(l OwnBackup) (o ownList, err error) {
	if l.Enabled == nil {
		return o, fmt.Errorf("%w: enabled is missing", ErrInvalid)
	}
	o.row, o.content, err = checkNew(NewList{URL: l.URL, Content: l.Content, Name: l.Name, Class: l.Class})
	o.enabled = *l.Enabled
	return o, err
}

func checkPolicy(p PolicyBackup, known map[ListRef]filter.Class) (PolicyBackup, error) {
	if p.Allow == nil || p.Block == nil || p.Lists == nil || p.SafeSearch == nil || p.YouTube == nil {
		return p, fmt.Errorf("%w: allow, block, lists, safeSearch and youtube are all needed", ErrInvalid)
	}
	err := checkYouTube(*p.YouTube)
	if err != nil {
		return p, err
	}
	if p.Name, err = checkPolicyName(p.Name); err != nil {
		return p, err
	}
	p.Services = slices.DeleteFunc(slices.Clone(p.Services), func(id string) bool { return !services.Known(id) })
	if err = CheckServices(p.Services, p.FreeTimes); err != nil {
		return p, err
	}
	if p.Allow, err = normalize(p.Allow); err != nil {
		return p, err
	}
	if p.Block, err = normalize(p.Block); err != nil {
		return p, err
	}
	for i, ref := range p.Lists {
		class, ok := known[ref]
		if !ok {
			return p, fmt.Errorf("%w: its list %d is not in the file", ErrInvalid, i+1)
		}
		if forAll(class) {
			return p, fmt.Errorf("its list %d: %w", i+1, refuseInPolicy(class))
		}
	}
	return p, nil
}

// Restored is what RestoreTx did, for whoever comes after it and for AfterRestore.
type Restored struct {
	Policies map[string]int64 // ids by name
	// Skipped are the ids of catalogue lists this version does not know, or whose URL an own list of the file keeps.
	Skipped []string
	// SkippedServices are the ids of blocked services this version does not know, each with its policy: "tiktok (Kids)".
	SkippedServices []string

	removedPolicies []int64
	removedURLs     []string
}

// RestoreTx makes the lists, the own domains and the policies what c says. What is there already keeps its id: an own
// list by URL, a pasted one by name and class, a policy by name. Nothing in memory follows before AfterRestore.
func (m *Manager) RestoreTx(ctx context.Context, tx *sql.Tx, c CheckedBackup) (Restored, error) {
	out := Restored{SkippedServices: c.unknown}
	// First: a list only the routes from before use must not count as in use.
	if _, err := tx.ExecContext(ctx, `DELETE FROM dns_route_list`); err != nil {
		return Restored{}, fmt.Errorf("restore lists: %w", err)
	}
	ls, err := restoreLists(ctx, tx, c, m.entries(), &out)
	if err == nil {
		err = restoreRoutes(ctx, tx, c.routes, ls)
	}
	if err == nil {
		err = restorePolicies(ctx, tx, c.policies, &out)
	}
	if err == nil {
		err = restoreUses(ctx, tx, c.policies, ls, out.Policies)
	}
	if err == nil {
		err = writeRules(ctx, tx, everyPolicy, c.allow, c.block)
	}
	for _, p := range c.policies {
		if err == nil {
			err = writeRules(ctx, tx, out.Policies[p.Name], p.Allow, p.Block)
		}
	}
	if err != nil {
		return Restored{}, fmt.Errorf("restore lists: %w", err)
	}
	return out, nil
}

// restoring is what the file makes of the lists.
type restoring struct {
	ids   map[ListRef]int64 // of the file's
	class map[int64]filter.Class
	on    map[int64]bool // says the file
}

func restoreLists(
	ctx context.Context, tx *sql.Tx, c CheckedBackup, entries []catalog.Entry, out *Restored,
) (restoring, error) {
	ls := restoring{ids: map[ListRef]int64{}, class: map[int64]filter.Class{}, on: map[int64]bool{}}
	rows, err := readRows(ctx, tx)
	if err != nil {
		return ls, err
	}
	ownClass := make(map[ListRef]filter.Class, len(c.own))
	for _, o := range c.own {
		ownClass[o.ref] = o.class
	}
	number, have := refs{}, make(map[ListRef]row, len(rows))
	for i, r := range rows {
		if r.catalogID != "" {
			// An own list of the file may have made it into the catalogue since. One of another kind takes the row over.
			byURL := ListRef{URL: r.url}
			if class, ok := ownClass[byURL]; ok && !sameKind(class, r.class) {
				if _, err := tx.ExecContext(ctx, `UPDATE list SET catalog_id = NULL WHERE id = ?`, r.id); err != nil {
					return ls, err
				}
				r.catalogID, rows[i].catalogID = "", ""
			}
			have[byURL] = r
		}
		have[number.of(r)] = r
	}

	kept := make(map[int64]bool)
	for _, o := range c.own {
		if r, ok := have[o.ref]; ok {
			kept[r.id] = true
		}
	}
	for _, r := range rows {
		if r.catalogID != "" || kept[r.id] {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM list WHERE id = ?`, r.id); err != nil {
			return ls, err
		}
		if !r.pasted {
			out.removedURLs = append(out.removedURLs, r.url)
		}
	}
	for _, o := range c.own {
		r, ok := have[o.ref]
		if !ok || r.catalogID == "" {
			if r.id, err = restoreOwn(ctx, tx, o, r.id); err != nil {
				return ls, err
			}
			ls.class[r.id] = o.class
		}
		ls.ids[o.ref] = r.id
		ls.on[r.id] = ls.on[r.id] || o.enabled
	}

	// An own list that is gone or of another class by now may have kept an entry out of the catalogue until here.
	if err := syncCatalogue(ctx, tx, entries); err != nil {
		return ls, err
	}
	if rows, err = readRows(ctx, tx); err != nil {
		return ls, err
	}
	catalogued := make(map[string]int64)
	for _, r := range rows {
		if r.catalogID != "" {
			catalogued[r.catalogID], ls.class[r.id] = r.id, r.class
		}
	}
	for id, on := range c.catalogue {
		if row, ok := catalogued[id]; ok {
			ls.ids[ListRef{CatalogID: id}], ls.on[row] = row, ls.on[row] || on
		} else {
			out.Skipped = append(out.Skipped, id)
		}
	}
	slices.Sort(out.Skipped)
	return ls, nil
}

// restoreOwn writes an own list over the one with this id, or adds it when id is 0. It is not switched on yet.
func restoreOwn(ctx context.Context, tx *sql.Tx, o ownList, id int64) (int64, error) {
	if id == 0 {
		o.enabled = false // or insert puts it into the default policy
		return insert(ctx, tx, o.row, o.content)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE list SET name = ?, class = ? WHERE id = ?`, o.name, o.class, id); err != nil {
		return 0, err
	}
	if o.pasted { // unchanged it was not pasted just now
		if _, err := tx.ExecContext(ctx, `UPDATE list SET content = ?1, rules = ?2, updated_at = ?3
			WHERE id = ?4 AND content <> ?1`, o.content, o.rules, time.Now().UnixMilli(), id); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// restoreRoutes makes the routes rs; one of the same name keeps its id. A list that was skipped is left out, even if
// it was all the route is for: the owner sees the route and that it covers nothing.
func restoreRoutes(ctx context.Context, tx *sql.Tx, rs []checkedRoute, ls restoring) error {
	have, err := readRoutes(ctx, tx)
	if err != nil {
		return err
	}
	ids := make(map[string]int64, len(have))
	for _, h := range have {
		if slices.ContainsFunc(rs, func(r checkedRoute) bool { return r.Name == h.Name }) {
			ids[h.Name] = h.ID
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM dns_route WHERE id = ?`, h.ID); err != nil {
			return err
		}
	}
	for i, r := range rs {
		if r.ID = ids[r.Name]; r.ID == 0 {
			if r.ID, err = insertRoute(ctx, tx, r.Name, i); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `UPDATE dns_route SET position = ? WHERE id = ?`, i, r.ID); err != nil {
			return err
		}
		for _, ref := range r.refs {
			if id, ok := ls.ids[ref]; ok && !slices.Contains(r.Lists, id) {
				r.Lists = append(r.Lists, id)
			}
		}
		if err := writeRoute(ctx, tx, r.Route); err != nil {
			return err
		}
	}
	return nil
}

func restorePolicies(ctx context.Context, tx *sql.Tx, ps []PolicyBackup, out *Restored) error {
	have, err := policyIDs(ctx, tx)
	if err != nil {
		return err
	}
	out.Policies = make(map[string]int64, len(ps))
	defaultName := ""
	for _, p := range ps {
		if p.Default {
			defaultName = p.Name
			out.Policies[p.Name] = filter.DefaultPolicy
		} else if id, ok := have[p.Name]; ok && id != filter.DefaultPolicy {
			out.Policies[p.Name] = id
		}
	}
	for name, id := range have {
		if id == filter.DefaultPolicy || out.Policies[name] == id {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM policy WHERE id = ?`, id); err != nil {
			return err
		}
		out.removedPolicies = append(out.removedPolicies, id)
	}
	// Between the two: its new name may be that of a deleted one, its old one that of a new one.
	if _, err := tx.ExecContext(ctx, `UPDATE policy SET name = ? WHERE id = ?`, defaultName, filter.DefaultPolicy); err != nil {
		return err
	}
	for _, p := range ps {
		id, ok := out.Policies[p.Name]
		if !ok {
			if err := tx.QueryRowContext(ctx, `INSERT INTO policy (name) VALUES (?) RETURNING id`, p.Name).Scan(&id); err != nil {
				return err
			}
			out.Policies[p.Name] = id
		}
		if _, err := tx.ExecContext(ctx, `UPDATE policy SET safe_search = ?, youtube = ?, keep_dns = coalesce(?, 0) WHERE id = ?`,
			p.SafeSearch, p.YouTube, p.KeepDNS, id); err != nil {
			return err
		}
		// Never nil: that would keep what is there.
		if err := writeServices(ctx, tx, id, append([]string{}, p.Services...), p.FreeTimes.Sorted()); err != nil {
			return err
		}
	}
	return nil
}

// restoreUses says which policy uses which list, and which lists that count for all are on. The class of a catalogue
// list may not be the one it had when the file was written. One that counts for all by now is on when a policy used it.
// The other way round, one that is on and used by none counted for all, so it goes on in every policy.
func restoreUses(
	ctx context.Context, tx *sql.Tx, ps []PolicyBackup, ls restoring, policies map[string]int64,
) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM policy_list`); err != nil {
		return err
	}
	add := func(policy, list int64) error {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO policy_list (policy_id, list_id) VALUES (?, ?)`, policy, list)
		return err
	}
	used := make(map[int64]bool)
	for _, p := range ps {
		for _, ref := range p.Lists {
			id, ok := ls.ids[ref]
			if !ok {
				continue // of the catalogue, and skipped
			}
			used[id] = true
			if forAll(ls.class[id]) {
				continue
			}
			if err := add(policies[p.Name], id); err != nil {
				return err
			}
		}
	}
	for id, class := range ls.class {
		if forAll(class) {
			if _, err := tx.ExecContext(ctx, `UPDATE list SET enabled = ? WHERE id = ?`, ls.on[id] || used[id], id); err != nil {
				return err
			}
			continue
		}
		if !ls.on[id] || used[id] {
			continue
		}
		for _, policy := range policies {
			if err := add(policy, id); err != nil {
				return err
			}
		}
	}
	return syncEnabled(ctx, tx)
}

// AfterRestore brings the filter and what Reload hands on in step once the transaction of RestoreTx is committed.
func (m *Manager) AfterRestore(ctx context.Context, r Restored) error {
	err := m.Reload(ctx)
	for _, id := range r.removedPolicies { // as in RemovePolicy
		m.opt.OnPolicyPause(id, time.Time{})
	}
	for _, u := range r.removedURLs { // does nothing for one the filter still uses
		m.opt.Filter.Forget(u)
	}
	return err
}

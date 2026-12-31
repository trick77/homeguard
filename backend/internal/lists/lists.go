// Package lists owns the blocklists and the user's own rules in the database and keeps the filter in step with them.
package lists

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ncruces/go-sqlite3"
	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/catalog"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/services"
	"github.com/trick77/homeguard/internal/store"
)

const (
	// keyLastID holds the highest list id ever given: SQLite reuses a deleted one, and the query log and the
	// incidents of the deleted list would turn into the next one's.
	keyLastID = "last_list_id"

	updateTimeout = 10 * time.Second // of storing one list's state

	maxContentBytes = 2 << 20 // of a pasted list
	maxNameRunes    = 80
)

var (
	// ErrNotFound is a list that does not exist.
	ErrNotFound = errors.New("list not found")
	// ErrExists is a new list whose URL is there already.
	ErrExists = errors.New("a list with this URL exists")
	// ErrCatalogue is the removal or renaming of a catalogue list.
	ErrCatalogue = errors.New("a catalogue list can only be switched off")
	// ErrInvalid wraps what is wrong with a new list or rule. The text is safe to show.
	ErrInvalid = errors.New("invalid input")
)

// Options configures a Manager.
type Options struct {
	DB     *sql.DB
	Filter *filter.Filter
	Log    *slog.Logger
	Now    func() time.Time // for the policies' pauses; nil for time.Now
	// OnPolicyPause is told when the pause of each policy ends, the zero time for none: by Start, after every change, and
	// when a policy is gone. It must not change the Manager. nil: not called.
	OnPolicyPause func(policy int64, until time.Time)
	// OnSafeSearch is told what every policy enforces, also those with nothing on: by Start and after every change. by
	// replaces the one before, a policy that is gone is not in it, and is the callee's to keep. It must not change the
	// Manager. nil: not called.
	OnSafeSearch func(by map[int64]safesearch.Choice)
	// OnKeepDNS is told in the same way which policies refuse the names of other encrypted resolvers.
	OnKeepDNS func(on map[int64]bool)
	// OnServices is told in the same way which services each policy blocks, and when not.
	OnServices func(by map[int64]services.Choice)
	// OnRoutes is told in the same way of the DNS routes, in their order. Their upstreams are new values every time.
	OnRoutes func([]Route)
	// Probe asks a new resolver of a route before it is stored. A dnsproxy.CheckError is shown. nil for dnsproxy.Check.
	Probe func(ctx context.Context, u dnsproxy.Upstream) error
	// OnThreats is called when the filter may know threats it did not before: after the download of a threat list and
	// after every Reload. It must not wait, Reload holds a lock. nil: not called.
	OnThreats func()
}

// Manager changes lists, rules and policies. Safe for concurrent use.
type Manager struct {
	opt     Options
	entries func() []catalog.Entry

	// reload is held from the read of the database to the filter's change, so the last write always wins.
	reload sync.Mutex
}

// List is one list with its state.
type List struct {
	ID          int64
	CatalogID   string // "" for the user's own
	Name        string // of the catalogue, or ownName for an own list
	Description string
	URL         string // shortened, see display; "" for a pasted one
	Pasted      bool   // its content is in the database, it is never downloaded
	Class       filter.Class
	Enabled     bool    // a nuisance or allow list: in at least one policy; another one for all of them
	Policies    []int64 // those that use it, never nil; none but for a nuisance or allow list
	Routed      bool    // a DNS route uses it
	Recommended bool
	Rules       int
	UpdatedAt   time.Time // zero: never loaded; of the last change for a pasted one
	PublishedAt time.Time // by its maintainer; zero: not in use, pasted, or the list does not say
	Error       string    // of the last download
}

// NewList is a list of the owner's own: URL or Content, never both.
type NewList struct {
	URL, Content, Name string
	Class              filter.Class
	// Unused leaves a nuisance or allow list out of every policy, for one meant for a DNS route: else it would block there.
	Unused bool
}

// New returns a Manager; Start fills the filter.
func New(o Options) *Manager {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.OnPolicyPause == nil {
		o.OnPolicyPause = func(int64, time.Time) {}
	}
	if o.OnSafeSearch == nil {
		o.OnSafeSearch = func(map[int64]safesearch.Choice) {}
	}
	if o.OnKeepDNS == nil {
		o.OnKeepDNS = func(map[int64]bool) {}
	}
	if o.OnServices == nil {
		o.OnServices = func(map[int64]services.Choice) {}
	}
	if o.OnRoutes == nil {
		o.OnRoutes = func([]Route) {}
	}
	if o.Probe == nil {
		o.Probe = dnsproxy.Check
	}
	if o.OnThreats == nil {
		o.OnThreats = func() {}
	}
	return &Manager{opt: o, entries: catalog.Entries}
}

// Start brings the catalogue into the database and loads the filter.
func (m *Manager) Start(ctx context.Context) error {
	var before, after []row
	err := m.tx(ctx, "start lists", func(tx *sql.Tx) (err error) {
		if before, err = readRows(ctx, tx); err != nil {
			return err
		}
		if err = syncCatalogue(ctx, tx, m.entries()); err != nil {
			return err
		}
		after, err = readRows(ctx, tx)
		return err
	})
	if err != nil {
		return err
	}
	m.carryCopies(before, after)
	return m.Reload(ctx)
}

// carryCopies keeps the stored copy of every catalogue list whose URL changed: until the first download from the new
// one, which may never succeed, the list would be empty. A URL that another list had or has keeps its own copy.
func (m *Manager) carryCopies(before, after []row) {
	had, has := make(map[string]bool, len(before)), make(map[string]bool, len(after))
	old := make(map[int64]string, len(before)) // URL by list
	for _, r := range before {
		had[r.url] = true
		old[r.id] = r.url
	}
	for _, r := range after {
		has[r.url] = true
	}
	for _, r := range after {
		if from := old[r.id]; from != "" && r.url != "" && from != r.url && !has[from] && !had[r.url] {
			m.opt.Filter.Carry(from, r.url)
		}
	}
}

// classesForAll are the classes of the lists that count for every policy: list.enabled is their own switch, and they
// are never in policy_list. inClassesForAll is the same in SQL, with classesForAll as its arguments.
var classesForAll = []any{filter.Threat, filter.Resolvers, filter.Engines}

const inClassesForAll = `(class IN (?, ?, ?))`

func forAll(class filter.Class) bool { return slices.Contains(classesForAll, any(class)) }

// refuseInPolicy is why a list for which forAll holds cannot be switched in one policy.
func refuseInPolicy(class filter.Class) error {
	switch class {
	case filter.Resolvers:
		return fmt.Errorf(`%w: a list of resolvers counts for every profile with "DNS stays here" on`, ErrInvalid)
	case filter.Engines:
		return fmt.Errorf("%w: a list of search engines counts for every profile with Safe Search on", ErrInvalid)
	}
	return fmt.Errorf("%w: a threat list counts for every profile", ErrInvalid)
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// readRows reads every list without the content of the pasted ones, which can be large.
func readRows(ctx context.Context, db querier) ([]row, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, coalesce(catalog_id, ''), name, coalesce(url, ''),
		content IS NOT NULL, class, enabled, EXISTS (SELECT 1 FROM dns_route_list WHERE list_id = list.id), rules,
		updated_at, error FROM list ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("read lists: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.catalogID, &r.name, &r.url, &r.pasted, &r.class, &r.enabled, &r.routed, &r.rules,
			&r.updated, &r.err); err != nil {
			return nil, fmt.Errorf("read lists: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read lists: %w", err)
	}
	return out, nil
}

// readContents is the content of every pasted list in use, by id.
func readContents(ctx context.Context, db querier) (map[int64]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, content FROM list WHERE content IS NOT NULL
		AND (enabled = 1 OR EXISTS (SELECT 1 FROM dns_route_list WHERE list_id = list.id))`)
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

// blocksOrAllows reports whether the filter's Match goes by the lists of this class, not Listed alone.
func blocksOrAllows(class filter.Class) bool {
	return class == filter.Nuisance || class == filter.Threat || class == filter.Allow
}

// sameKind reports whether an own list of class own may become a catalogue list of class entry. Between any others it
// would no longer block what the owner has it for.
func sameKind(own, entry filter.Class) bool {
	return own == entry || blocksOrAllows(own) && blocksOrAllows(entry)
}

// available is entries by id without those whose URL an own list of another kind holds. The row of such an entry is
// treated as if it had left the catalogue, so in use it becomes an own list too and may hold the URL of a further one.
func available(entries []catalog.Entry, rows []row) map[string]catalog.Entry {
	out := make(map[string]catalog.Entry, len(entries))
	for _, e := range entries {
		out[e.ID] = e
	}
	for again := true; again; {
		again = false
		own := make(map[string]filter.Class) // by URL
		for _, r := range rows {
			if _, ok := out[r.catalogID]; !ok && !r.pasted && (r.catalogID == "" || r.inUse()) {
				own[r.url] = r.class
			}
		}
		for id, e := range out {
			if class, held := own[e.URL]; held && !sameKind(class, e.Class) {
				delete(out, id)
				again = true
			}
		}
	}
	return out
}

// syncCatalogue makes the catalogue's rows match entries. None is switched on by it, and none in use disappears: one
// that left the catalogue becomes the user's own. An own list of another kind keeps its URL, see available.
func syncCatalogue(ctx context.Context, tx *sql.Tx, entries []catalog.Entry) error {
	// A threat list in use counts for every policy, and so do the others of classesForAll. Spelled out in policy_list
	// until all is in step, it still does when it becomes a nuisance list or gives way to one.
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO policy_list (policy_id, list_id)
		SELECT policy.id, list.id FROM policy, list WHERE list.enabled = 1 AND `+inClassesForAll,
		classesForAll...); err != nil {
		return fmt.Errorf("sync catalogue: %w", err)
	}
	rows, err := readRows(ctx, tx)
	if err != nil {
		return err
	}
	listed := available(entries, rows)
	known := make(map[string]row) // by catalogue id
	own := make(map[string]row)   // by URL
	for _, r := range rows {
		e, ok := listed[r.catalogID]
		switch {
		case r.pasted: // no URL an entry could take over
		case r.catalogID == "":
			own[r.url] = r
		case !ok && r.inUse():
			_, err = tx.ExecContext(ctx, `UPDATE list SET catalog_id = NULL WHERE id = ?`, r.id)
			own[r.url] = r
		case !ok:
			_, err = tx.ExecContext(ctx, `DELETE FROM list WHERE id = ?`, r.id)
		default:
			known[e.ID] = r
			if r.url != e.URL {
				// Out of the way first: an entry may take over the URL another one gives up.
				_, err = tx.ExecContext(ctx, `UPDATE list SET url = 'moving:' || catalog_id WHERE id = ?`, r.id)
			}
		}
		if err != nil {
			return fmt.Errorf("sync catalogue: %w", err)
		}
	}
	for _, e := range entries {
		if _, ok := listed[e.ID]; !ok {
			continue
		}
		if err := syncEntry(ctx, tx, e, known, own); err != nil {
			return fmt.Errorf("sync catalogue entry %s: %w", e.ID, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM policy_list WHERE list_id IN (SELECT id FROM list WHERE `+
		inClassesForAll+`)`, classesForAll...); err != nil {
		return fmt.Errorf("sync catalogue: %w", err)
	}
	return nil
}

func syncEntry(ctx context.Context, tx *sql.Tx, e catalog.Entry, known, own map[string]row) error {
	r, isKnown := known[e.ID]
	mine, isOwn := own[e.URL]
	switch {
	case isKnown && r.url == e.URL:
		_, err := tx.ExecContext(ctx, `UPDATE list SET class = ? WHERE id = ?`, e.Class, r.id)
		return err
	case isKnown:
		if isOwn {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO policy_list (policy_id, list_id)
				SELECT policy_id, ? FROM policy_list WHERE list_id = ?`, r.id, mine.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO dns_route_list (route_id, list_id)
				SELECT route_id, ? FROM dns_route_list WHERE list_id = ?`, r.id, mine.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM list WHERE id = ?`, mine.id); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE list SET url = ?, class = ?, enabled = ?, rules = 0, updated_at = NULL,
			error = '', stale_notified = 0 WHERE id = ?`, e.URL, e.Class, r.enabled || mine.enabled, r.id)
		return err
	case isOwn:
		// The user had it before the catalogue did.
		_, err := tx.ExecContext(ctx, `UPDATE list SET catalog_id = ?, class = ? WHERE id = ?`, e.ID, e.Class, mine.id)
		return err
	}
	_, err := insert(ctx, tx, row{catalogID: e.ID, url: e.URL, class: e.Class}, "")
	return err
}

// insert adds r under an id no list had before, whatever r.id says. One that is on is so in the default policy, one of
// classesForAll in all. content counts for a pasted one only.
func insert(ctx context.Context, tx *sql.Tx, r row, content string) (int64, error) {
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT 1 + max(
		coalesce((SELECT CAST(value AS INTEGER) FROM setting WHERE key = ?), 0),
		coalesce((SELECT max(id) FROM list), 0))`, keyLastID).Scan(&id); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO list
		(id, catalog_id, name, url, content, class, enabled, rules, updated_at)
		VALUES (?, nullif(?, ''), ?, ?, ?, ?, ?, ?, ?)`,
		id, r.catalogID, r.name, sql.NullString{String: r.url, Valid: !r.pasted},
		sql.NullString{String: content, Valid: r.pasted}, r.class, r.enabled, r.rules, r.updated); err != nil {
		return 0, err
	}
	if r.enabled && !forAll(r.class) {
		if err := useList(ctx, tx, filter.DefaultPolicy, id, true); err != nil {
			return 0, err
		}
	}
	return id, setSetting(ctx, tx, keyLastID, id)
}

// setSetting stores value as text.
func setSetting(ctx context.Context, tx *sql.Tx, key string, value any) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, CAST(? AS TEXT))
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// switchList switches a nuisance or allow list in the default policy, another one for every policy.
func switchList(ctx context.Context, tx *sql.Tx, id int64, on bool) error {
	class, err := listClass(ctx, tx, id)
	if err != nil {
		return err
	}
	if !forAll(class) {
		return useList(ctx, tx, filter.DefaultPolicy, id, on)
	}
	_, err = tx.ExecContext(ctx, `UPDATE list SET enabled = ? WHERE id = ?`, on, id)
	return err
}

// Updated stores a list's state after a download, it is filter.Options.OnUpdate. A pasted list never gets here.
func (m *Manager) Updated(s filter.ListState) {
	ctx, cancel := context.WithTimeout(context.Background(), updateTimeout)
	defer cancel()
	at := sql.NullInt64{Int64: s.UpdatedAt.UnixMilli(), Valid: !s.UpdatedAt.IsZero()}
	if _, err := m.opt.DB.ExecContext(ctx, `UPDATE list SET rules = ?, updated_at = ?, error = ? WHERE id = ?`,
		s.Rules, at, s.Error, s.ID); err != nil {
		m.opt.Log.Error("storing a list's state failed", "list", s.ID, logging.Err(err))
	}
	// Also when that failed: the filter has the new rules.
	if s.Error == "" && s.Class == filter.Threat {
		m.opt.OnThreats()
	}
}

// adopt stores the state of every copy the filter loaded that is newer than its row: after a crash, or beside a
// restored database, no download comes to correct the row before the copy is due.
func (m *Manager) adopt(ctx context.Context) {
	for _, s := range m.opt.Filter.Lists() {
		// One from the future would keep the list from ever counting as stale.
		if s.UpdatedAt.IsZero() || s.UpdatedAt.After(time.Now()) {
			continue
		}
		// Compared in the statement: a download may store a later state meanwhile.
		if _, err := m.opt.DB.ExecContext(ctx, `UPDATE list SET rules = ?, updated_at = ?, error = ?
			WHERE id = ? AND coalesce(updated_at, 0) < ?`,
			s.Rules, s.UpdatedAt.UnixMilli(), s.Error, s.ID, s.UpdatedAt.UnixMilli()); err != nil {
			m.opt.Log.Error("storing a list's state failed", "list", s.ID, logging.Err(err))
		}
	}
}

// Lists returns the catalogue's lists in its order, then the user's own. One in use carries the filter's state, which
// knows of the copy loaded from disk before the first download.
func (m *Manager) Lists(ctx context.Context) ([]List, error) {
	rows, err := readRows(ctx, m.opt.DB)
	if err != nil {
		return nil, err
	}
	uses, err := readUses(ctx, m.opt.DB)
	if err != nil {
		return nil, err
	}
	usedBy := make(map[int64][]int64) // policies by list
	for _, u := range uses {
		usedBy[u.list] = append(usedBy[u.list], u.policy)
	}
	live := make(map[int64]filter.ListState)
	for _, s := range m.opt.Filter.Lists() {
		live[s.ID] = s
	}
	entries := m.entries()
	out := make([]List, 0, len(rows))
	order := make(map[int64]int, len(rows))
	for _, r := range rows {
		l := List{ID: r.id, Name: ownName(r), Pasted: r.pasted, Class: r.class, Enabled: r.enabled, Rules: r.rules,
			Error: r.err, Policies: append([]int64{}, usedBy[r.id]...), Routed: r.routed}
		if !r.pasted {
			l.URL = display(r.url)
		}
		if r.updated != nil {
			l.UpdatedAt = time.UnixMilli(*r.updated)
		}
		if s, ok := live[r.id]; ok && r.inUse() {
			l.Rules, l.PublishedAt, l.Error = s.Rules, s.PublishedAt, s.Error
			if !r.pasted { // the filter does not know when it was pasted
				l.UpdatedAt = s.UpdatedAt
			}
		}
		order[r.id] = len(entries)
		if i := slices.IndexFunc(entries, func(e catalog.Entry) bool { return e.ID == r.catalogID }); i >= 0 {
			e := entries[i]
			l.CatalogID, l.Name, l.Description, l.Recommended = e.ID, e.Name, e.Description, e.Recommended
			order[r.id] = i
			if e.Recommended {
				order[r.id] -= len(entries) // before all others
			}
		}
		out = append(out, l)
	}
	slices.SortStableFunc(out, func(a, b List) int { return order[a.ID] - order[b.ID] })
	return out, nil
}

// display is rawURL without the places a paid list's key can be in: user info, query and all of the path but the
// file. The filter shortens the same way but only for lists in use, and exports no function for it.
func display(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "invalid URL"
	}
	dir, file := path.Split(u.Path)
	if dir != "" && dir != "/" {
		dir = "/…/"
	}
	return u.Scheme + "://" + u.Host + dir + file
}

// ownName is what a list goes by that is not in the catalogue.
func ownName(r row) string {
	switch {
	case r.name != "":
		return r.name
	case r.pasted:
		return fmt.Sprintf("Pasted list %d", r.id)
	}
	return shortName(r.url)
}

// shortName is what a list without a name goes by: the host and the file name of its URL.
func shortName(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "invalid URL"
	}
	if _, file := path.Split(u.Path); file != "" {
		return u.Host + "/" + file
	}
	return u.Host
}

// SetEnabled switches a nuisance or allow list in the default policy: switched off there it is still Enabled while
// another policy uses it. Any other list it switches for every policy.
func (m *Manager) SetEnabled(ctx context.Context, id int64, on bool) error {
	return m.change(ctx, "switch list", func(ctx context.Context, tx *sql.Tx) error {
		return switchList(ctx, tx, id, on)
	})
}

// checkContent returns pasted content as it is stored and the number of its rules.
func checkContent(content string) (string, int, error) {
	content = strings.TrimSpace(content)
	if len(content) > maxContentBytes {
		return "", 0, fmt.Errorf("%w: the list is larger than %d MiB", ErrInvalid, maxContentBytes>>20)
	}
	set, err := filter.Parse(strings.NewReader(content))
	if err != nil {
		return "", 0, fmt.Errorf("%w: a line of the list is too long", ErrInvalid)
	}
	if set.Rules() == 0 {
		return "", 0, fmt.Errorf("%w: no usable rule in the list", ErrInvalid)
	}
	return content, set.Rules(), nil
}

func checkName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > maxNameRunes {
		return "", fmt.Errorf("%w: the name is longer than %d characters", ErrInvalid, maxNameRunes)
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return "", fmt.Errorf("%w: the name has a control character", ErrInvalid)
	}
	return name, nil
}

// checkNew returns n as it is stored, with its content.
func checkNew(n NewList) (r row, content string, err error) {
	r = row{url: strings.TrimSpace(n.URL), pasted: strings.TrimSpace(n.Content) != "", class: n.Class, enabled: !n.Unused}
	if r.pasted == (r.url != "") {
		return row{}, "", fmt.Errorf("%w: a list has either a URL or content", ErrInvalid)
	}
	if n.Class != filter.Nuisance && n.Class != filter.Allow && !forAll(n.Class) {
		return row{}, "", fmt.Errorf("%w: the class is nuisance, threat, allow, resolvers or engines", ErrInvalid)
	}
	if r.name, err = checkName(n.Name); err != nil {
		return row{}, "", err
	}
	if r.pasted {
		now := time.Now().UnixMilli()
		r.updated = &now
		content, r.rules, err = checkContent(n.Content)
		return r, content, err
	}
	u, err := url.Parse(r.url)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return row{}, "", fmt.Errorf("%w: not an http(s) URL", ErrInvalid)
	}
	return r, "", nil
}

// Add stores a list of the user's own and switches it on. Its errors never quote the URL, which may hold a key, nor
// the content.
func (m *Manager) Add(ctx context.Context, n NewList) (List, error) {
	r, content, err := checkNew(n)
	if err != nil {
		return List{}, err
	}
	var id int64
	err = m.change(ctx, "add list", func(ctx context.Context, tx *sql.Tx) error {
		var err error
		id, err = insert(ctx, tx, r, content)
		if errors.Is(err, sqlite3.CONSTRAINT_UNIQUE) {
			return ErrExists
		}
		return err
	})
	if err != nil {
		return List{}, err
	}
	ls, err := m.Lists(context.WithoutCancel(ctx))
	if err != nil {
		return List{}, err
	}
	i := slices.IndexFunc(ls, func(l List) bool { return l.ID == id })
	if i < 0 {
		return List{}, ErrNotFound // removed again meanwhile
	}
	return ls[i], nil
}

// ownURL is the URL of one of the user's own lists, "" for a pasted one.
func ownURL(ctx context.Context, tx *sql.Tx, id int64) (string, error) {
	var catalogued bool
	var rawURL string
	err := tx.QueryRowContext(ctx, `SELECT catalog_id IS NOT NULL, coalesce(url, '') FROM list WHERE id = ?`, id).
		Scan(&catalogued, &rawURL)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err == nil && catalogued {
		return "", ErrCatalogue
	}
	return rawURL, err
}

// Rename names one of the user's own lists, "" gives it back the derived name.
func (m *Manager) Rename(ctx context.Context, id int64, name string) error {
	name, err := checkName(name)
	if err != nil {
		return err
	}
	return m.tx(ctx, "rename list", func(tx *sql.Tx) error { // the filter knows no names
		if _, err := ownURL(ctx, tx, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE list SET name = ? WHERE id = ?`, name, id)
		return err
	})
}

// Content returns what is in a pasted list, ErrInvalid for one with a URL.
func (m *Manager) Content(ctx context.Context, id int64) (string, error) {
	var content sql.NullString
	err := m.opt.DB.QueryRowContext(ctx, `SELECT content FROM list WHERE id = ?`, id).Scan(&content)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read list content: %w", err)
	}
	if !content.Valid {
		return "", fmt.Errorf("%w: not a pasted list", ErrInvalid)
	}
	return content.String, nil
}

// SetContent replaces what is in a pasted list. Its errors never quote the content.
func (m *Manager) SetContent(ctx context.Context, id int64, content string) error {
	content, rules, err := checkContent(content)
	if err != nil {
		return err
	}
	return m.change(ctx, "set list content", func(ctx context.Context, tx *sql.Tx) error {
		var pasted bool
		err := tx.QueryRowContext(ctx, `SELECT content IS NOT NULL FROM list WHERE id = ?`, id).Scan(&pasted)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !pasted {
			return fmt.Errorf("%w: not a pasted list", ErrInvalid)
		}
		_, err = tx.ExecContext(ctx, `UPDATE list SET content = ?, rules = ?, updated_at = ? WHERE id = ?`,
			content, rules, time.Now().UnixMilli(), id)
		return err
	})
}

// Refresh has a list with a URL downloaded now and returns at once; the result shows in Lists. ErrInvalid for a pasted
// list and for one that is not in use.
func (m *Manager) Refresh(ctx context.Context, id int64) error {
	var pasted bool
	err := m.opt.DB.QueryRowContext(ctx, `SELECT content IS NOT NULL FROM list WHERE id = ?`, id).Scan(&pasted)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("refresh list: %w", err)
	}
	if pasted {
		return fmt.Errorf("%w: a pasted list has no URL to download it from", ErrInvalid)
	}
	if !m.opt.Filter.Refresh(id) {
		return fmt.Errorf("%w: the list is switched off", ErrInvalid)
	}
	return nil
}

// Remove deletes one of the user's own lists, from every policy too, and its stored copy.
func (m *Manager) Remove(ctx context.Context, id int64) error {
	var rawURL string
	err := m.change(ctx, "remove list", func(ctx context.Context, tx *sql.Tx) error {
		var err error
		if rawURL, err = ownURL(ctx, tx, id); err != nil {
			return err
		}
		if err = unrouted(ctx, tx, id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM list WHERE id = ?`, id)
		return err
	})
	if err != nil {
		return err
	}
	if rawURL != "" { // a pasted list has no copy
		m.opt.Filter.Forget(rawURL)
	}
	return nil
}

// Rules returns the user's own domains that count for every policy, sorted.
func (m *Manager) Rules(ctx context.Context) (allow, block []string, err error) {
	rules, err := readRules(ctx, m.opt.DB)
	if err != nil {
		return nil, nil, err
	}
	allow, block = rules[everyPolicy].both()
	return allow, block, nil
}

// SetRule allows or blocks one domain in a policy, 0 for every policy; one that is there takes the new action. One at a
// time: replacing all of them would lose what was written since the caller read them.
func (m *Manager) SetRule(ctx context.Context, policy int64, domain, action string) error {
	domain, err := normalizeDomain(domain)
	if err != nil {
		return err
	}
	if err := checkAction(action); err != nil {
		return err
	}
	return m.change(ctx, "set rule", func(ctx context.Context, tx *sql.Tx) error {
		if err := needRulePolicy(ctx, tx, policy); err != nil {
			return err
		}
		return writeRule(ctx, tx, policy, domain, action)
	})
}

// RemoveRule drops one own domain of a policy, 0 for those of every policy, if it still has the action: the caller may
// not know yet that the other one took its place. None there is no error.
func (m *Manager) RemoveRule(ctx context.Context, policy int64, domain, action string) error {
	domain, err := normalizeDomain(domain)
	if err != nil {
		return err
	}
	if err := checkAction(action); err != nil {
		return err
	}
	return m.change(ctx, "remove rule", func(ctx context.Context, tx *sql.Tx) error {
		if err := needRulePolicy(ctx, tx, policy); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM rule WHERE coalesce(policy_id, 0) = ? AND domain = ? AND action = ?`,
			policy, domain, action)
		return err
	})
}

func checkAction(action string) error {
	if action != store.ActionAllow && action != store.ActionBlock {
		return fmt.Errorf("%w: the action is allow or block", ErrInvalid)
	}
	return nil
}

// needRulePolicy is needPolicy, but everyPolicy will do.
func needRulePolicy(ctx context.Context, tx *sql.Tx, policy int64) error {
	if policy == everyPolicy {
		return nil
	}
	return needPolicy(ctx, tx, policy)
}

func normalize(domains []string) ([]string, error) {
	out := make([]string, 0, len(domains))
	for _, s := range domains {
		d, err := normalizeDomain(s)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

func normalizeDomain(s string) (string, error) {
	d := filter.Normalize(strings.TrimSpace(s))
	if !filter.ValidName(d) {
		return "", fmt.Errorf("%w: %q is not a domain", ErrInvalid, s)
	}
	return d, nil
}

func writeRule(ctx context.Context, tx *sql.Tx, policy int64, domain, action string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO rule (policy_id, domain, action) VALUES (nullif(?, 0), ?, ?)
		ON CONFLICT (coalesce(policy_id, 0), domain) DO UPDATE SET action = excluded.action`, policy, domain, action)
	return err
}

// writeRules replaces the own domains of a policy, or those of everyPolicy, for a restore. Allow is written last: it
// wins.
func writeRules(ctx context.Context, tx *sql.Tx, policy int64, allow, block []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM rule WHERE coalesce(policy_id, 0) = ?`, policy); err != nil {
		return fmt.Errorf("write rules: %w", err)
	}
	for _, set := range []struct {
		action  string
		domains []string
	}{{store.ActionBlock, block}, {store.ActionAllow, allow}} {
		for _, d := range set.domains {
			if err := writeRule(ctx, tx, policy, d, set.action); err != nil {
				return fmt.Errorf("write rules: %w", err)
			}
		}
	}
	return nil
}

// Reload hands the lists in use, the rules and the policies to the filter, and the policies' pauses, safe search,
// blocked services and whether DNS stays here on, after every change of them in the database.
func (m *Manager) Reload(ctx context.Context) error {
	m.reload.Lock()
	defer m.reload.Unlock()
	rows, err := readRows(ctx, m.opt.DB)
	if err != nil {
		return err
	}
	contents, err := readContents(ctx, m.opt.DB)
	if err != nil {
		return err
	}
	allow, block, err := m.Rules(ctx)
	if err != nil {
		return err
	}
	ps, err := m.Policies(ctx)
	if err != nil {
		return err
	}
	routes, err := m.Routes(ctx)
	if err != nil {
		return err
	}
	policies := make([]filter.PolicySpec, 0, len(ps))
	choices := make(map[int64]safesearch.Choice, len(ps))
	keepDNS := make(map[int64]bool, len(ps))
	blocked := make(map[int64]services.Choice, len(ps))
	for _, p := range ps {
		policies = append(policies, filter.PolicySpec{ID: p.ID, Allow: p.Allow, Block: p.Block, Lists: p.Lists})
		choices[p.ID] = safesearch.Choice{Search: p.SafeSearch, YouTube: p.YouTube}
		keepDNS[p.ID] = p.KeepDNS
		blocked[p.ID] = services.Choice{Blocked: p.Services, Free: p.FreeTimes}
	}
	var specs []filter.ListSpec
	for _, r := range rows {
		content, known := contents[r.id]
		// A pasted list without one was removed or switched off between the two reads; that change reloads too.
		// One a route uses may have become a threat list in the catalogue: loaded, it would block for everybody.
		if (r.enabled || r.routed && r.class == filter.Nuisance) && (known || !r.pasted) {
			specs = append(specs, filter.ListSpec{
				ID: r.id, URL: r.url, Content: content, Pasted: r.pasted, Class: r.class,
			})
		}
	}
	m.opt.Filter.SetPolicies(allow, block, policies)
	m.opt.Filter.SetLists(specs)
	m.opt.OnRoutes(routes) // after the lists they go by
	m.opt.OnSafeSearch(choices)
	m.opt.OnKeepDNS(keepDNS)
	m.opt.OnServices(blocked)
	for _, p := range ps {
		m.opt.OnPolicyPause(p.ID, p.PausedUntil)
	}
	m.adopt(ctx)
	m.opt.OnThreats()
	return nil
}

// change runs f in a transaction and reloads the filter. A caller that goes away in between must not leave the filter
// behind the database, so ctx's end does not count.
func (m *Manager) change(ctx context.Context, what string, f func(context.Context, *sql.Tx) error) error {
	ctx = context.WithoutCancel(ctx)
	if err := m.tx(ctx, what, func(tx *sql.Tx) error { return f(ctx, tx) }); err != nil {
		return err
	}
	return m.Reload(ctx)
}

// tx runs f in a transaction, what names it in the error.
func (m *Manager) tx(ctx context.Context, what string, f func(*sql.Tx) error) error {
	tx, err := m.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after the commit
	if err := f(tx); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

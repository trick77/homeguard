package lists

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ncruces/go-sqlite3"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
)

const (
	maxRoutes         = 20
	maxRouteUpstreams = 8 // as many as there can be of the others
	maxRouteDomains   = 1000
)

var (
	// ErrRouteNotFound is a route that does not exist.
	ErrRouteNotFound = errors.New("DNS route not found")
	// ErrRouteExists is a name that another route has.
	ErrRouteExists = errors.New("a DNS route with this name exists")
)

// NewRoute is what a route is to be.
type NewRoute struct {
	Name      string
	Domains   []string
	Lists     []int64 // of class nuisance
	Upstreams []NewRouteUpstream
}

// NewRouteUpstream is one the route has already, by ID, or a new Address.
type NewRouteUpstream struct {
	ID      int64
	Address string
}

// Routes returns the routes in the order they are looked at, never nil. Their upstreams are new values on every call.
func (m *Manager) Routes(ctx context.Context) ([]Route, error) { return readRoutes(ctx, m.opt.DB) }

func readRoutes(ctx context.Context, db querier) ([]Route, error) {
	out := []Route{}
	at := make(map[int64]int)
	read := func(query string, scan func(*sql.Rows) error) error {
		if err := eachRow(ctx, db, query, scan); err != nil {
			return fmt.Errorf("read DNS routes: %w", err)
		}
		return nil
	}
	if err := read(`SELECT id, name FROM dns_route ORDER BY position, id`, func(rows *sql.Rows) error {
		r := Route{Domains: []string{}, Lists: []int64{}, Upstreams: []RouteUpstream{}}
		if err := rows.Scan(&r.ID, &r.Name); err != nil {
			return err
		}
		at[r.ID] = len(out)
		out = append(out, r)
		return nil
	}); err != nil {
		return nil, err
	}
	// of is the route a row belongs to, nil for one added since the first read.
	of := func(id int64) *Route {
		if i, ok := at[id]; ok {
			return &out[i]
		}
		return nil
	}
	if err := read(`SELECT route_id, domain FROM dns_route_domain ORDER BY route_id, domain`, func(rows *sql.Rows) error {
		var d routeDomain
		if err := rows.Scan(&d.route, &d.domain); err != nil {
			return err
		}
		if r := of(d.route); r != nil {
			r.Domains = append(r.Domains, d.domain)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := read(`SELECT route_id, list_id FROM dns_route_list ORDER BY route_id, list_id`, func(rows *sql.Rows) error {
		var l routeList
		if err := rows.Scan(&l.route, &l.list); err != nil {
			return err
		}
		if r := of(l.route); r != nil {
			r.Lists = append(r.Lists, l.list)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := read(`SELECT route_id, id, address FROM dns_route_upstream ORDER BY route_id, position, id`,
		func(rows *sql.Rows) error {
			var route int64
			var u RouteUpstream
			var address string
			if err := rows.Scan(&route, &u.ID, &address); err != nil {
				return err
			}
			p, err := dnsproxy.ParseRouteUpstream(address)
			if err != nil {
				return fmt.Errorf("resolver %d: %w", u.ID, err)
			}
			if r := of(route); r != nil {
				u.Upstream = p
				r.Upstreams = append(r.Upstreams, u)
			}
			return nil
		}); err != nil {
		return nil, err
	}
	return out, nil
}

// checkRoute returns n as it is stored; its upstreams are left to checkRouteUpstreams.
func checkRoute(n NewRoute) (Route, error) {
	if len(n.Domains) == 0 && len(n.Lists) == 0 {
		return Route{}, fmt.Errorf("%w: a DNS route needs a domain or a list", ErrInvalid)
	}
	return checkRouteContent(n)
}

// checkRouteContent is checkRoute for a route that may be for nothing.
func checkRouteContent(n NewRoute) (Route, error) {
	name, err := checkName(n.Name)
	if err != nil {
		return Route{}, err
	}
	if name == "" {
		return Route{}, fmt.Errorf("%w: a DNS route needs a name", ErrInvalid)
	}
	domains, err := normalize(n.Domains)
	if err != nil {
		return Route{}, err
	}
	r := Route{
		Name: name, Domains: slices.Compact(slices.Sorted(slices.Values(domains))),
		Lists: slices.Compact(slices.Sorted(slices.Values(n.Lists))),
	}
	if len(r.Domains) > maxRouteDomains {
		return Route{}, fmt.Errorf("%w: at most %d domains of its own", ErrInvalid, maxRouteDomains)
	}
	return r, nil
}

// checkRouteUpstreams returns the upstreams of wanted, those named by ID from have. No error quotes an address.
func checkRouteUpstreams(wanted []NewRouteUpstream, have []RouteUpstream) ([]RouteUpstream, error) {
	if len(wanted) == 0 {
		return nil, fmt.Errorf("%w: a DNS route needs a resolver", ErrInvalid)
	}
	if len(wanted) > maxRouteUpstreams {
		return nil, fmt.Errorf("%w: at most %d resolvers", ErrInvalid, maxRouteUpstreams)
	}
	out := make([]RouteUpstream, 0, len(wanted))
	for _, w := range wanted {
		var u RouteUpstream
		if w.ID != 0 {
			i := slices.IndexFunc(have, func(h RouteUpstream) bool { return h.ID == w.ID })
			if i < 0 {
				return nil, fmt.Errorf("%w: the route no longer has one of these resolvers", ErrInvalid)
			}
			u = have[i]
		} else {
			p, err := dnsproxy.ParseRouteUpstream(strings.TrimSpace(w.Address))
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
			}
			u.Upstream = p
		}
		if slices.ContainsFunc(out, func(o RouteUpstream) bool { return o.Address() == u.Address() }) {
			return nil, fmt.Errorf("%w: a resolver is there twice", ErrInvalid)
		}
		out = append(out, u)
	}
	return out, nil
}

// probe asks the upstreams that are new, one after the other, and returns the first error.
func (m *Manager) probe(ctx context.Context, us []RouteUpstream) error {
	for _, u := range us {
		if u.ID != 0 {
			continue
		}
		if err := m.opt.Probe(ctx, u.Upstream); err != nil {
			return err
		}
	}
	return nil
}

// AddRoute stores a route, looked at last. ErrRouteExists for a name taken, ErrInvalid for what cannot be, Probe's error
// for a resolver that does not answer. No error quotes an address.
func (m *Manager) AddRoute(ctx context.Context, n NewRoute) (Route, error) {
	r, err := checkRoute(n)
	if err != nil {
		return Route{}, err
	}
	if r.Upstreams, err = checkRouteUpstreams(n.Upstreams, nil); err != nil {
		return Route{}, err
	}
	// Outside the transaction: it takes seconds when there is no answer.
	if err := m.probe(ctx, r.Upstreams); err != nil {
		return Route{}, err
	}
	err = m.change(ctx, "add DNS route", func(ctx context.Context, tx *sql.Tx) error {
		var count, position int
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(max(position) + 1, 0) FROM dns_route`).
			Scan(&count, &position); err != nil {
			return err
		}
		if count >= maxRoutes {
			return fmt.Errorf("%w: at most %d DNS routes", ErrInvalid, maxRoutes)
		}
		if err := needRoutable(ctx, tx, r.Lists); err != nil {
			return err
		}
		if r.ID, err = insertRoute(ctx, tx, r.Name, position); err != nil {
			return err
		}
		return writeRoute(ctx, tx, r)
	})
	if err != nil {
		return Route{}, err
	}
	return m.route(context.WithoutCancel(ctx), r.ID)
}

// ChangeRoute replaces all of a route but its place. Errors as in AddRoute, ErrRouteNotFound when there is none with
// this id.
func (m *Manager) ChangeRoute(ctx context.Context, id int64, n NewRoute) (Route, error) {
	r, err := checkRoute(n)
	if err != nil {
		return Route{}, err
	}
	old, err := m.route(ctx, id)
	if err != nil {
		return Route{}, err
	}
	r.ID = id
	if r.Upstreams, err = checkRouteUpstreams(n.Upstreams, old.Upstreams); err != nil {
		return Route{}, err
	}
	if err := m.probe(ctx, r.Upstreams); err != nil {
		return Route{}, err
	}
	err = m.change(ctx, "change DNS route", func(ctx context.Context, tx *sql.Tx) error {
		if err := needRoutable(ctx, tx, r.Lists); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE dns_route SET name = ? WHERE id = ?`, r.Name, id)
		if err := routeChanged(res, err); err != nil {
			return err
		}
		return writeRoute(ctx, tx, r)
	})
	if err != nil {
		return Route{}, err
	}
	return m.route(context.WithoutCancel(ctx), id)
}

// RemoveRoute deletes a route; its names go to the usual upstreams again.
func (m *Manager) RemoveRoute(ctx context.Context, id int64) error {
	return m.change(ctx, "remove DNS route", func(ctx context.Context, tx *sql.Tx) error {
		return routeChanged(tx.ExecContext(ctx, `DELETE FROM dns_route WHERE id = ?`, id))
	})
}

// OrderRoutes sets the order they are looked at in. ids are those of all routes, or it is ErrInvalid.
func (m *Manager) OrderRoutes(ctx context.Context, ids []int64) error {
	return m.change(ctx, "order DNS routes", func(ctx context.Context, tx *sql.Tx) error {
		var stored []int64
		if err := eachRow(ctx, tx, `SELECT id FROM dns_route ORDER BY id`, func(rows *sql.Rows) error {
			var id int64
			err := rows.Scan(&id)
			stored = append(stored, id)
			return err
		}); err != nil {
			return err
		}
		if !slices.Equal(slices.Sorted(slices.Values(ids)), stored) {
			return fmt.Errorf("%w: the order has to name every DNS route once", ErrInvalid)
		}
		for i, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE dns_route SET position = ? WHERE id = ?`, i, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (m *Manager) route(ctx context.Context, id int64) (Route, error) {
	rs, err := m.Routes(ctx)
	if err != nil {
		return Route{}, err
	}
	i := slices.IndexFunc(rs, func(r Route) bool { return r.ID == id })
	if i < 0 {
		return Route{}, ErrRouteNotFound
	}
	return rs[i], nil
}

// needRoutable is ErrInvalid unless every list exists and is of class nuisance: those of a threat are blocked for
// everybody, and the others name no sites.
func needRoutable(ctx context.Context, tx *sql.Tx, ids []int64) error {
	for _, id := range ids {
		class, err := listClass(ctx, tx, id)
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%w: a list of the DNS route does not exist", ErrInvalid)
		}
		if err != nil {
			return err
		}
		if class != filter.Nuisance {
			return fmt.Errorf("%w: a DNS route takes lists of the class nuisance only", ErrInvalid)
		}
	}
	return nil
}

func insertRoute(ctx context.Context, tx *sql.Tx, name string, position int) (id int64, err error) {
	err = tx.QueryRowContext(ctx, `INSERT INTO dns_route (position, name) VALUES (?, ?) RETURNING id`, position, name).
		Scan(&id)
	if errors.Is(err, sqlite3.CONSTRAINT_UNIQUE) {
		return 0, ErrRouteExists
	}
	return id, err
}

// routeChanged is ErrRouteNotFound for a statement that matched no route, ErrRouteExists for a name taken.
func routeChanged(res sql.Result, err error) error {
	if errors.Is(err, sqlite3.CONSTRAINT_UNIQUE) {
		return ErrRouteExists
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrRouteNotFound
	}
	return err
}

// writeRoute replaces what belongs to route r.ID. An upstream with an ID keeps it.
func writeRoute(ctx context.Context, tx *sql.Tx, r Route) error {
	for _, q := range []string{
		`DELETE FROM dns_route_domain WHERE route_id = ?`, `DELETE FROM dns_route_list WHERE route_id = ?`,
		`DELETE FROM dns_route_upstream WHERE route_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, r.ID); err != nil {
			return err
		}
	}
	for _, d := range r.Domains {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns_route_domain (route_id, domain) VALUES (?, ?)`, r.ID, d); err != nil {
			return err
		}
	}
	for _, l := range r.Lists {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns_route_list (route_id, list_id) VALUES (?, ?)`, r.ID, l); err != nil {
			return err
		}
	}
	for i, u := range r.Upstreams {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns_route_upstream (id, route_id, position, address)
			VALUES (nullif(?, 0), ?, ?, ?)`, u.ID, r.ID, i, u.Address()); err != nil {
			return err
		}
	}
	return nil
}

// unrouted is ErrInvalid, with the route's name, for a list that a route uses: without it the names would quietly go to
// the usual upstreams.
func unrouted(ctx context.Context, tx *sql.Tx, list int64) error {
	var name string
	err := tx.QueryRowContext(ctx, `SELECT name FROM dns_route JOIN dns_route_list ON route_id = id WHERE list_id = ?
		ORDER BY position LIMIT 1`, list).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: the DNS route %q uses this list, take it out there first", ErrInvalid, name)
}

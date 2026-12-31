package httpapi

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
)

// maxRouteBody is for all of a route's domains, which are always sent together.
const maxRouteBody = 1 << 20

type routeListBody struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Loaded    bool     `json:"loaded"`    // until it is, its names go to the usual upstreams
	Error     string   `json:"error"`     // of the last download
	BlockedIn []string `json:"blockedIn"` // the profiles that block it: there none of its names is asked for
	// Unfit is set when the catalogue made it a list of another class than nuisance: the route no longer goes by it.
	Unfit bool `json:"unfit"`
}

type routeUpstreamEntry struct {
	ID      int64  `json:"id"`
	Address string `json:"address"` // shortened: the path may hold an account's key
	// Usual is set when the same address is among the upstreams for all other names: it then sees both.
	Usual bool `json:"usual"`
}

type dnsRouteBody struct {
	ID        int64                `json:"id"`
	Name      string               `json:"name"`
	Domains   []string             `json:"domains"`
	Lists     []routeListBody      `json:"lists"`
	Upstreams []routeUpstreamEntry `json:"upstreams"`
	// FailedSince is since when none of its resolvers answered, null while one does or none was asked yet.
	FailedSince *time.Time `json:"failedSince"`
	// NoEffect is set when every profile blocks all the route is for.
	NoEffect bool `json:"noEffect"`
}

type dnsRoutesBody struct {
	Routes []dnsRouteBody `json:"routes"`
}

// dnsRouteBodies is what the API shows of rs.
func (a api) dnsRouteBodies(ctx context.Context, rs []lists.Route) ([]dnsRouteBody, error) {
	ls, err := a.Lists.Lists(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := a.Lists.Policies(ctx)
	if err != nil {
		return nil, err
	}
	ups, err := a.DNSConf.Upstreams(ctx)
	if err != nil {
		return nil, err
	}
	failed := a.Proxy.RouteFailures()
	out := make([]dnsRouteBody, 0, len(rs))
	for _, r := range rs {
		b := dnsRouteBody{
			ID: r.ID, Name: r.Name, Domains: r.Domains, Lists: []routeListBody{}, Upstreams: []routeUpstreamEntry{},
			FailedSince: optional(failed[r.ID]), NoEffect: len(r.Domains) == 0 && len(r.Lists) > 0,
		}
		for _, l := range ls {
			if !slices.Contains(r.Lists, l.ID) {
				continue
			}
			lb := routeListBody{
				ID: l.ID, Name: l.Name, Loaded: !l.UpdatedAt.IsZero(), Error: l.Error, BlockedIn: []string{},
				Unfit: l.Class != filter.Nuisance,
			}
			for _, p := range ps {
				if slices.Contains(l.Policies, p.ID) {
					lb.BlockedIn = append(lb.BlockedIn, p.Name)
				}
			}
			b.NoEffect = b.NoEffect && !lb.Unfit && len(lb.BlockedIn) == len(ps)
			b.Lists = append(b.Lists, lb)
		}
		for _, u := range r.Upstreams {
			b.Upstreams = append(b.Upstreams, routeUpstreamEntry{
				ID: u.ID, Address: u.String(), Usual: slices.ContainsFunc(ups, func(o dnsconf.Upstream) bool {
					return hostOf(o.String()) == hostOf(u.String())
				}),
			})
		}
		out = append(out, b)
	}
	return out, nil
}

// hostOf is the IP address in what an upstream is shown as, whatever the protocol and the port: they lead to the same
// operator.
func hostOf(shown string) string {
	if _, rest, ok := strings.Cut(shown, "://"); ok {
		shown = rest
	}
	if ap, err := netip.ParseAddrPort(shown); err == nil {
		return ap.Addr().String()
	}
	return strings.Trim(shown, "[]")
}

func (a api) dnsRoutes(w http.ResponseWriter, r *http.Request) error {
	rs, err := a.Lists.Routes(r.Context())
	if err != nil {
		return err
	}
	b, err := a.dnsRouteBodies(r.Context(), rs)
	if err != nil {
		return err
	}
	return ok(w, dnsRoutesBody{Routes: b})
}

type newRouteUpstream struct {
	ID      int64  `json:"id"` // of one the route has: its address is not known in full outside
	Address string `json:"address"`
}

type newDNSRouteBody struct {
	Name      string             `json:"name"`
	Domains   []string           `json:"domains"`
	Lists     []int64            `json:"lists"`
	Upstreams []newRouteUpstream `json:"upstreams"`
}

func decodeRoute(w http.ResponseWriter, r *http.Request) (lists.NewRoute, error) {
	b, err := decodeUpTo[newDNSRouteBody](w, r, maxRouteBody)
	if err != nil {
		return lists.NewRoute{}, err
	}
	n := lists.NewRoute{Name: b.Name, Domains: b.Domains, Lists: b.Lists}
	for _, u := range b.Upstreams {
		n.Upstreams = append(n.Upstreams, lists.NewRouteUpstream(u))
	}
	return n, nil
}

func (a api) addDNSRoute(w http.ResponseWriter, r *http.Request) error {
	n, err := decodeRoute(w, r)
	if err != nil {
		return err
	}
	route, err := a.Lists.AddRoute(r.Context(), n)
	if err != nil {
		return err
	}
	b, err := a.dnsRouteBodies(r.Context(), []lists.Route{route})
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusCreated, b[0])
	return nil
}

func (a api) changeDNSRoute(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	n, err := decodeRoute(w, r)
	if err != nil {
		return err
	}
	_, err = a.Lists.ChangeRoute(r.Context(), id, n)
	return done(w, err)
}

func (a api) removeDNSRoute(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Lists.RemoveRoute(r.Context(), id))
}

func (a api) orderDNSRoutes(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[orderBody](w, r)
	if err != nil {
		return err
	}
	return done(w, a.Lists.OrderRoutes(r.Context(), b.IDs))
}

// routeNames is the name of every DNS route by id.
func (a api) routeNames(ctx context.Context) (map[int64]string, error) {
	rs, err := a.Lists.Routes(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]string, len(rs))
	for _, r := range rs {
		out[r.ID] = r.Name
	}
	return out, nil
}

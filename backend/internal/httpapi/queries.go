package httpapi

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/addrinfo"
	"github.com/trick77/homeguard/internal/asnet"
	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/store"
)

const (
	queriesPerPage    = 100 // unless the request sets a limit
	maxQueriesPerPage = 1000
)

type queriesBody struct {
	Queries []queryBody `json:"queries"`
	Next    *string     `json:"next"` // the next page's before, null at the end
}

func (a api) queries(w http.ResponseWriter, r *http.Request) error {
	params, err := queryParams(r)
	if err != nil {
		return err
	}
	where, args, err := queryFilter(params)
	if err != nil {
		return err
	}
	limit, err := queryLimit(params)
	if err != nil {
		return err
	}
	names, err := a.listNames(r.Context())
	if err != nil {
		return err
	}
	routes, err := a.routeNames(r.Context())
	if err != nil {
		return err
	}
	qs, err := selectAll(r.Context(), a.DB, func(rows *sql.Rows) (queryBody, error) {
		var (
			q            queryBody
			ts, list     int64
			route        int64
			qtype, rcode int
			info         addrinfo.Row
		)
		err := rows.Scan(append([]any{
			&q.ID, &ts, &q.DeviceID, &q.DeviceName, &q.ClientIP, &q.Name, &qtype, &q.Result, &q.Cached, &rcode, &list,
			&q.Rule, &q.AnswerIP, &q.DurationMS, &q.Note, &q.Policy, &route,
		}, info.Dest()...)...)
		if d, ok := behaviour.Registrable(q.Name); ok && d != q.Name {
			q.Domain = d
		}
		q.TS, q.Qtype, q.Rcode, q.List = fromMillis(ts), qtypeName(qtype), rcodeName(rcode), names[list]
		q.ListRemoved = list != 0 && q.List == ""
		q.Service, q.Route = blockedService(q.Note, q.Rule), routes[route]
		q.AnswerInfo, q.AnswerPublic = info.Info(), publicAnswer(q.AnswerIP)
		return q, err
	}, queriesStatement(where), append(args, limit+1)...) // one more than a page tells whether it ends
	if err != nil {
		return fmt.Errorf("read queries: %w", err)
	}
	addNetworks(a, qs, func(q *queryBody) (string, **asnet.Network) { return q.AnswerIP, &q.AnswerNetwork })
	b := queriesBody{Queries: qs}
	if len(qs) > limit {
		b.Queries = qs[:limit]
		next := strconv.FormatInt(b.Queries[limit-1].ID, 10)
		b.Next = &next
	}
	return ok(w, b)
}

// queriesStatement is the SELECT for a page of the query log under queryFilter's WHERE clause; the last argument is the
// limit. By id, which is the order of writing: a time is no unique cursor.
func queriesStatement(where string) string {
	return `SELECT q.id, q.ts, coalesce(q.device_id, 0), coalesce(` + store.DeviceLabel + `, ''), q.client_ip, q.name, q.qtype, q.result,
			q.cached, q.rcode, coalesce(q.list_id, 0), q.rule, q.answer_ip, q.duration_ms, q.note,
			coalesce(d.policy_id, ` + strconv.FormatInt(filter.DefaultPolicy, 10) + `), coalesce(q.route_id, 0),
			` + addrinfo.Columns + `
		FROM query q LEFT JOIN device d ON d.id = q.device_id LEFT JOIN addr_info ai ON ai.addr = q.answer_ip` +
		where + ` ORDER BY q.id DESC LIMIT ?`
}

// queryParams refuses a malformed query string. URL.Query drops the broken pair, and its filter would count as not set:
// the answer would hold more than was asked for.
func queryParams(r *http.Request) (url.Values, error) {
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, badRequest("the query string is not valid, encode % as %25 and ; as %3B")
	}
	return params, nil
}

// queryLimit is how many queries the request wants per page.
func queryLimit(params url.Values) (int, error) {
	s := params.Get("limit")
	if s == "" {
		return queriesPerPage, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > maxQueriesPerPage {
		return 0, badRequest(fmt.Sprintf("limit is a number from 1 to %d", maxQueriesPerPage))
	}
	return n, nil
}

// queryFilter turns the request's filters into a WHERE clause, "" for none, and its arguments.
func queryFilter(params url.Values) (where string, args []any, err error) {
	var conds []string
	add := func(cond string, arg any) { conds, args = append(conds, cond), append(args, arg) }
	device := "q.device_id = ?"
	if params.Get("result") == store.ResultThreatBlocked {
		// The + keeps the planner off query_device: threats are few, a device's rows are many.
		device = "+q.device_id = ?"
	}
	for _, p := range []struct{ name, cond string }{{"before", "q.id < ?"}, {"device", device}} {
		s := params.Get(p.name)
		if s == "" {
			continue
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return "", nil, badRequest(p.name + " is not a number")
		}
		add(p.cond, n)
	}
	for _, p := range []struct{ name, cond string }{{"since", "q.ts >= ?"}, {"until", "q.ts < ?"}} {
		s := params.Get(p.name)
		if s == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return "", nil, badRequest(p.name + " is not a time such as 2026-01-02T15:04:05Z")
		}
		add(p.cond, t.UnixMilli())
	}
	if s := params.Get("client"); s != "" {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return "", nil, badRequest("client is not an IP address")
		}
		add("q.client_ip = ?", addr.Unmap().WithZone("").String()) // as the DNS server hands it to the log
	}
	switch s := params.Get("result"); s {
	case "":
	case store.ResultAllowed:
		add("q.result = ?", s)
	case store.ResultBlocked, store.ResultThreatBlocked:
		// The partial index query_blocked needs the literal: a bound value does not imply its condition.
		add("q.result = ? AND q.result <> 'allowed'", s)
	default:
		return "", nil, badRequest("result is allowed, blocked or threat_blocked")
	}
	if s := strings.TrimSpace(params.Get("q")); s != "" {
		pattern := "%" + likeEscaper.Replace(s) + "%"
		if name, ok := quoted(s); ok { // exactly this name: t.co is in microsoft.com too
			pattern = likeEscaper.Replace(name)
		}
		add(`q.name LIKE ? ESCAPE '\'`, pattern)
	}
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	return where, args, nil
}

// quoted is what stands between the double quotes around s, if they are there.
func quoted(s string) (string, bool) {
	rest, opened := strings.CutPrefix(s, `"`)
	inner, closed := strings.CutSuffix(rest, `"`)
	return inner, opened && closed
}

// likeEscaper makes LIKE take a text as it is; _ is common in names.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func qtypeName(t int) string { return dns.Type(t).String() } //nolint:gosec // written from a uint16

func rcodeName(c int) string {
	if s, ok := dns.RcodeToString[c]; ok {
		return s
	}
	return "RCODE" + strconv.Itoa(c)
}

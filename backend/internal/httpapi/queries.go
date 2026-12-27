package httpapi

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/store"
)

const queriesPerPage = 100

type queryBody struct {
	ID         int64     `json:"id"`
	TS         time.Time `json:"ts"`
	DeviceID   int64     `json:"deviceId"` // 0 for unknown
	DeviceName string    `json:"deviceName"`
	ClientIP   string    `json:"clientIp"`
	Name       string    `json:"name"`
	Qtype      string    `json:"qtype"`
	Result     string    `json:"result"`
	Cached     bool      `json:"cached"`
	Rcode      string    `json:"rcode"`
	List       string    `json:"list"`
	Rule       string    `json:"rule"`
	AnswerIP   string    `json:"answerIp"`
	DurationMS int64     `json:"durationMs"`
}

type queriesBody struct {
	Queries []queryBody `json:"queries"`
	Next    *string     `json:"next"` // the next page's before, null at the end
}

func (a api) queries(w http.ResponseWriter, r *http.Request) error {
	where, args, err := queryFilter(r.URL.Query())
	if err != nil {
		return err
	}
	names, err := a.listNames(r.Context())
	if err != nil {
		return err
	}
	// By id, which is the order of writing: a time is no unique cursor. One more than a page tells whether it ends.
	qs, err := selectAll(r.Context(), a.DB, func(rows *sql.Rows) (queryBody, error) {
		var (
			q            queryBody
			ts, list     int64
			qtype, rcode int
		)
		err := rows.Scan(&q.ID, &ts, &q.DeviceID, &q.DeviceName, &q.ClientIP, &q.Name, &qtype, &q.Result, &q.Cached,
			&rcode, &list, &q.Rule, &q.AnswerIP, &q.DurationMS)
		q.TS, q.Qtype, q.Rcode, q.List = fromMillis(ts), qtypeName(qtype), rcodeName(rcode), names[list]
		return q, err
	}, `SELECT q.id, q.ts, coalesce(q.device_id, 0), coalesce(d.name, ''), q.client_ip, q.name, q.qtype, q.result,
			q.cached, q.rcode, coalesce(q.list_id, 0), q.rule, q.answer_ip, q.duration_ms
		FROM query q LEFT JOIN device d ON d.id = q.device_id`+where+` ORDER BY q.id DESC LIMIT ?`,
		append(args, queriesPerPage+1)...)
	if err != nil {
		return fmt.Errorf("read queries: %w", err)
	}
	b := queriesBody{Queries: qs}
	if len(qs) > queriesPerPage {
		b.Queries = qs[:queriesPerPage]
		next := strconv.FormatInt(b.Queries[queriesPerPage-1].ID, 10)
		b.Next = &next
	}
	return ok(w, b)
}

// queryFilter turns the request's filters into a WHERE clause, "" for none, and its arguments.
func queryFilter(params url.Values) (where string, args []any, err error) {
	var conds []string
	add := func(cond string, arg any) { conds, args = append(conds, cond), append(args, arg) }
	for _, p := range []struct{ name, cond string }{{"before", "q.id < ?"}, {"device", "q.device_id = ?"}} {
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
	switch s := params.Get("result"); s {
	case "":
	case store.ResultAllowed, store.ResultAdBlocked, store.ResultThreatBlocked:
		add("q.result = ?", s)
	default:
		return "", nil, badRequest("result is allowed, ad_blocked or threat_blocked")
	}
	if s := strings.TrimSpace(params.Get("q")); s != "" {
		add(`q.name LIKE ? ESCAPE '\'`, "%"+likeEscaper.Replace(s)+"%")
	}
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	return where, args, nil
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

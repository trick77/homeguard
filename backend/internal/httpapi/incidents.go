package httpapi

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/trick77/homeguard/internal/asnet"
	"github.com/trick77/homeguard/internal/store"
)

const (
	maxIncidents  = 200
	maxLookups    = 50
	maxDeliveries = 100
)

// incidentAsked is when the device last asked. A look-back find has the time it was found in last_seen, until the name is
// asked for again.
const incidentAsked = `CASE WHEN i.origin = 'lookback' AND i.count = 1 THEN i.asked_at ELSE i.last_seen END`

// asked is incidentAsked of i.
func (i incidentBody) asked() time.Time {
	if i.found() {
		return *i.AskedAt
	}
	return i.LastSeen
}

// found reports a look-back find whose name was not asked for since.
func (i incidentBody) found() bool {
	return i.Origin == store.IncidentOriginLookback && i.Count == 1 && i.AskedAt != nil
}

// incidentsLatest is the order of the incidents i where nothing else is asked for.
const incidentsLatest = `i.last_seen DESC, i.id DESC`

// incidentSorts is what the incidents can be sorted by; names are those of the lists.
func incidentSorts(names map[int64]string) map[string]sortKey {
	return map[string]sortKey{
		"device": deviceSort,
		// Behaviour has no name that was asked for, its indicator is a constant: last in both directions.
		"name": {
			expr: `i.indicator COLLATE NOCASE`, lead: `i.kind = ?`, leadArgs: []any{store.IncidentKindBehaviour},
		},
		"list":  listSort(names),
		"count": {expr: `i.count`, desc: true},
		"first": {expr: `i.first_seen`, desc: true},
		"last":  {expr: `i.last_seen`, desc: true},
	}
}

// listSort goes by the names of the lists. Incidents without one are last in both directions.
func listSort(names map[int64]string) sortKey {
	type list struct {
		id   int64
		name string
	}
	var ls []list
	for id, name := range names {
		if name != "" {
			ls = append(ls, list{id, strings.Map(foldASCII, name)})
		}
	}
	slices.SortFunc(ls, func(a, b list) int { return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.id, b.id)) })
	var rank strings.Builder
	rank.WriteString(`CASE coalesce(i.list_id, 0) WHEN 0 THEN NULL`) // a CASE needs a WHEN, there may be no list
	for n, l := range ls {
		fmt.Fprintf(&rank, " WHEN %d THEN %d", l.id, n)
	}
	rank.WriteString(` END`)
	return sortKey{expr: rank.String(), lead: `(` + rank.String() + `) IS NULL`}
}

// foldASCII folds like SQLite's NOCASE, by which the other columns go.
func foldASCII(r rune) rune {
	if 'A' <= r && r <= 'Z' {
		return r + 'a' - 'A'
	}
	return r
}

// readIncidents returns the first incidents, at most limit, that match cond, in an order and its arguments.
func (a api) readIncidents(
	ctx context.Context, limit int, order string, orderArgs []any, cond string, args ...any,
) ([]incidentBody, error) {
	names, err := a.listNames(ctx)
	if err != nil {
		return nil, err
	}
	now := a.Now().UnixMilli()
	is, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (incidentBody, error) {
		var (
			i           incidentBody
			first, last int64
			asked       sql.NullInt64
			muted       sql.NullInt64
		)
		err := rows.Scan(&i.ID, &i.Kind, &i.DeviceID, &i.DeviceName, &i.DeviceIP, &i.Indicator, &i.ListID, &i.Class, &i.State,
			&i.Count, &first, &last, &i.Passed, &i.Origin, &asked, &muted)
		i.FirstSeen, i.LastSeen, i.Muted = fromMillis(first), fromMillis(last), muted.Int64 > now
		i.AskedAt = nullTime(asked)
		i.ListName = names[i.ListID]
		return i, err
	}, `SELECT i.id, i.kind, i.device_id, `+store.DeviceLabel+`, `+deviceIP+`, i.indicator, coalesce(i.list_id, 0), i.class,
			i.state, i.count, i.first_seen, i.last_seen, i.passed_at IS NOT NULL, i.origin, i.asked_at,
			d.muted_until
		FROM incident i JOIN device d ON d.id = i.device_id
		WHERE `+cond+` ORDER BY `+order+` LIMIT ?`, slices.Concat(args, orderArgs, []any{limit})...)
	if err != nil {
		return nil, fmt.Errorf("read incidents: %w", err)
	}
	return is, nil
}

type incidentsBody struct {
	Incidents []incidentBody `json:"incidents"` // the first maxIncidents in the order asked for
	Total     int            `json:"total"`
}

func (a api) incidents(w http.ResponseWriter, r *http.Request) error {
	params := r.URL.Query()
	cond, args := "i.state = ?", []any{store.IncidentOpen}
	switch s := params.Get("state"); s {
	case "", store.IncidentOpen:
	case store.IncidentResolved:
		args[0] = s
	case "all":
		cond, args = "true", nil
	default:
		return badRequest("state is open, resolved or all")
	}
	var names map[int64]string
	if params.Get("sort") == "list" {
		var err error
		if names, err = a.listNames(r.Context()); err != nil {
			return err
		}
	}
	order, orderArgs, err := sortOrder(params, incidentSorts(names), "last", incidentsLatest)
	if err != nil {
		return err
	}
	is, err := a.readIncidents(r.Context(), maxIncidents, order, orderArgs, cond, args...)
	if err != nil {
		return err
	}
	total := len(is)
	if total == maxIncidents {
		if err := a.DB.QueryRowContext(r.Context(), `SELECT count(*) FROM incident i WHERE `+cond, args...).
			Scan(&total); err != nil {
			return fmt.Errorf("count incidents: %w", err)
		}
	}
	return ok(w, incidentsBody{Incidents: is, Total: total})
}

func (a api) incident(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	is, err := a.readIncidents(ctx, 1, incidentsLatest, nil, "i.id = ?", id)
	if err != nil {
		return err
	}
	if len(is) == 0 {
		return sql.ErrNoRows
	}
	b := incidentDetail{incidentBody: is[0], Lookups: []lookupEntry{}, Signals: []signalBody{}}
	if b.Kind == store.IncidentKindBehaviour {
		b.Signals, err = a.readSignals(ctx, maxIncidentSignals, signalsLatest, nil, "s.incident_id = ?", id)
	} else {
		b.Lookups, err = a.readLookups(ctx, b.DeviceID, b.Indicator, b.Origin == store.IncidentOriginLookback)
	}
	if err != nil {
		return err
	}
	var held, bundled bool
	if err := a.DB.QueryRowContext(ctx, `SELECT explanation, held = 1 AND state = ?, notified_with IS NOT NULL
		FROM incident WHERE id = ?`, store.IncidentOpen, id).Scan(&b.Explanation, &held, &bundled); err != nil {
		return fmt.Errorf("read an incident's details: %w", err)
	}
	b.Deliveries, err = selectAll(ctx, a.DB, func(rows *sql.Rows) (deliveryBody, error) {
		var (
			d  deliveryBody
			at sql.NullInt64
		)
		err := rows.Scan(&d.Channel, &d.State, &d.Attempts, &d.Error, &at)
		d.At = nullTime(at)
		return d, err
	}, `SELECT c.name, d.state, d.attempts, d.error, d.sent_at FROM incident i JOIN delivery d ON d.incident_id = i.id
			OR (d.incident_id = i.notified_with AND d.created_at = i.notified_at) -- not that one's earlier messages
		JOIN channel c ON c.id = d.channel_id WHERE i.id = ? ORDER BY d.id DESC LIMIT ?`, id, maxDeliveries)
	if err != nil {
		return fmt.Errorf("read an incident's deliveries: %w", err)
	}
	return ok(w, incidentAnswer{incidentDetail: b, Held: held, Bundled: bundled})
}

// incidentAnswer is an incident's detail and how it was reported, which only the detail shows.
type incidentAnswer struct {
	incidentDetail
	Held    bool `json:"held"`    // waits to be reported together with the device's other threats
	Bundled bool `json:"bundled"` // was reported together with them
}

// lookupsStatement gathers the ids from the indexes first: a device's rows are many, those of an indicator few. Latest is
// by id, the order of writing. The partial index query_rule needs its condition spelled out. Names below the indicator
// are searched in the index query_name alone, without the rows.
const lookupsStatement = `SELECT q.ts, q.name, q.qtype, q.result, q.cached, q.answer_ip, q.note FROM query q
	WHERE q.id IN (
		SELECT id FROM (SELECT id FROM query WHERE device_id = ?1 AND name = ?2 ORDER BY id DESC LIMIT ?3)
		UNION SELECT id FROM (SELECT id FROM query WHERE device_id = ?1 AND rule = ?2 AND rule <> '' ORDER BY id DESC LIMIT ?3)
		UNION SELECT id FROM (SELECT id FROM query INDEXED BY query_name WHERE ?4 AND device_id = ?1
			AND substr(name, -length(?2) - 1) = '.' || ?2 ORDER BY id DESC LIMIT ?3)) -- not LIKE: "_" is a character of names
	ORDER BY q.id DESC LIMIT ?3`

// readLookups returns the latest queries of a device for an indicator. below adds those for names under it that no rule
// matched: the lookups from before a list knew it carry none.
func (a api) readLookups(ctx context.Context, deviceID int64, indicator string, below bool) ([]lookupEntry, error) {
	ls, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (lookupEntry, error) {
		var (
			l     lookupEntry
			ts    int64
			qtype int
		)
		err := rows.Scan(&ts, &l.Name, &qtype, &l.Result, &l.Cached, &l.AnswerIP, &l.Note)
		l.TS, l.Qtype = fromMillis(ts), qtypeName(qtype)
		return l, err
	}, lookupsStatement, deviceID, indicator, maxLookups, below)
	if err != nil {
		return nil, fmt.Errorf("read an incident's lookups: %w", err)
	}
	addNetworks(a, ls, func(l *lookupEntry) (string, **asnet.Network) { return l.AnswerIP, &l.AnswerNetwork })
	return ls, nil
}

func (a api) resolveIncident(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Incidents.Resolve(r.Context(), id))
}

func (a api) allowIncident(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := context.WithoutCancel(r.Context()) // as in writeRule
	if err := a.Incidents.Allow(ctx, id); err != nil {
		return err
	}
	var indicator string
	if err := a.DB.QueryRowContext(ctx, `SELECT indicator FROM incident WHERE id = ?`, id).Scan(&indicator); err != nil {
		return fmt.Errorf("read the allowed name: %w", err)
	}
	return done(w, a.falsePositive(ctx, indicator))
}

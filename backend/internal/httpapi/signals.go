package httpapi

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/owndns"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/homeguard/internal/vpnapi"
)

const (
	maxSignals         = 200
	maxIncidentSignals = 50
)

// signalCounts is met by the signals s that are neither waiting for the model's verdict nor damped by it.
const signalCounts = `s.counted_at IS NOT NULL AND s.damped = 0`

// signalKinds is what the signals can be filtered by.
var signalKinds = []string{
	store.SignalNewDestination, store.SignalBeacon, store.SignalNXBurst, store.SignalLookupData,
	store.SignalYoungDestination, store.SignalFrozen, store.SignalBypass, store.SignalVPN,
	store.SignalDomainBurst,
}

// signalsLatest is the order of the signals s where nothing else is asked for.
const signalsLatest = `s.last_seen DESC, s.id DESC`

// signalSorts is what the signals can be sorted by.
func signalSorts() map[string]sortKey {
	return map[string]sortKey{
		"device": deviceSort,
		"domain": domainSort(),
		"count":  {expr: `s.count`, desc: true},
		"first":  {expr: `s.first_seen`, desc: true},
		"last":   {expr: `s.last_seen`, desc: true},
	}
}

// domainSort goes by what the UI shows for the subject: subjectName, else the subject itself.
func domainSort() sortKey {
	var (
		expr strings.Builder
		args []any
	)
	expr.WriteString(`CASE WHEN s.kind = ? THEN CASE s.subject`)
	args = append(args, store.SignalBypass)
	for _, p := range owndns.Providers() {
		expr.WriteString(` WHEN ? THEN ?`)
		args = append(args, p.ID, p.Name)
	}
	expr.WriteString(` ELSE s.subject END WHEN s.kind = ? THEN CASE s.subject`)
	args = append(args, store.SignalVPN)
	for _, p := range vpnapi.Providers() {
		expr.WriteString(` WHEN ? THEN ?`)
		args = append(args, p.ID, p.Name)
	}
	expr.WriteString(` ELSE s.subject END ELSE s.subject END COLLATE NOCASE`)
	return sortKey{expr: expr.String(), args: args}
}

// readSignals returns the first signals, at most limit, that match cond, in an order and its arguments.
func (a api) readSignals(
	ctx context.Context, limit int, order string, orderArgs []any, cond string, args ...any,
) ([]signalBody, error) {
	ss, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (signalBody, error) {
		var (
			s           signalBody
			detail      string
			first, last int64
			registered  sql.NullInt64
		)
		err := rows.Scan(&s.ID, &s.DeviceID, &s.DeviceName, &s.DeviceIP, &s.Kind, &s.Subject, &detail, &s.State,
			&s.Count, &first, &last, &s.IncidentID, &s.Verdict, &s.Damped, &registered)
		s.SubjectName = subjectName(s.Kind, s.Subject)
		s.Reason = behaviour.Reason(s.Kind, s.Subject, detail)
		s.FirstSeen, s.LastSeen, s.RegisteredAt = fromMillis(first), fromMillis(last), nullTime(registered)
		return s, err
	}, `SELECT s.id, s.device_id, `+store.DeviceLabel+`, `+deviceIP+`, s.kind, s.subject, s.detail, s.state, s.count, s.first_seen,
			s.last_seen, s.incident_id, s.verdict, s.damped, (SELECT registered_at FROM domain_age WHERE domain = s.subject)
		FROM signal s JOIN device d ON d.id = s.device_id
		WHERE `+cond+` ORDER BY `+order+` LIMIT ?`, slices.Concat(args, orderArgs, []any{limit})...)
	if err != nil {
		return nil, fmt.Errorf("read signals: %w", err)
	}
	return ss, nil
}

// subjectName returns what to show for a subject that is an id, "" for one that is a domain.
func subjectName(kind, subject string) string {
	switch kind {
	case store.SignalBypass:
		p, _ := owndns.ByID(subject)
		return p.Name
	case store.SignalVPN:
		p, _ := vpnapi.ByID(subject)
		return p.Name
	}
	return ""
}

type signalsBody struct {
	Signals []signalBody `json:"signals"` // the first maxSignals in the order asked for
	Total   int          `json:"total"`

	// Of all that match the filter, not only of those in Signals.
	Unusual int `json:"unusual"` // open and not damped, those waiting for their verdict included
	Damped  int `json:"damped"`  // open and damped

	Reasons []string `json:"reasons"` // why detection is limited, as in the overview
}

func (a api) signals(w http.ResponseWriter, r *http.Request) error {
	params := r.URL.Query()
	cond, args, err := signalFilter(params)
	if err != nil {
		return err
	}
	order, orderArgs, err := sortOrder(params, signalSorts(), "last", signalsLatest)
	if err != nil {
		return err
	}
	ss, err := a.readSignals(r.Context(), maxSignals, order, orderArgs, cond, args...)
	if err != nil {
		return err
	}
	var total, unusual, damped int
	if err := a.DB.QueryRowContext(r.Context(), `SELECT count(*), count(*) FILTER (WHERE s.state = ? AND s.damped = 0),
		count(*) FILTER (WHERE s.state = ? AND s.damped = 1) FROM signal s WHERE `+cond,
		slices.Concat([]any{store.SignalOpen, store.SignalOpen}, args)...).
		Scan(&total, &unusual, &damped); err != nil {
		return fmt.Errorf("count signals: %w", err)
	}
	ls, err := a.Lists.Lists(r.Context())
	if err != nil {
		return err
	}
	reasons, err := a.reasons(r.Context(), ls)
	if err != nil {
		return err
	}
	return ok(w, signalsBody{Signals: ss, Total: total, Unusual: unusual, Damped: damped, Reasons: reasons})
}

// signalFilter turns the request's filters into a condition and its arguments.
func signalFilter(params url.Values) (cond string, args []any, err error) {
	switch params.Get("state") {
	case "", "open":
		cond, args = "s.state = ?", []any{store.SignalOpen}
	case "closed":
		cond, args = "s.state <> ?", []any{store.SignalOpen}
	case "all":
		cond = "true"
	default:
		return "", nil, badRequest("state is open, closed or all")
	}
	if s := params.Get("device"); s != "" {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return "", nil, badRequest("device is not a number")
		}
		cond, args = cond+" AND s.device_id = ?", append(args, id)
	}
	if kind := params.Get("kind"); kind != "" {
		if !slices.Contains(signalKinds, kind) {
			return "", nil, badRequest("kind is " + strings.Join(signalKinds, ", "))
		}
		cond, args = cond+" AND s.kind = ?", append(args, kind)
	}
	return cond, args, nil
}

func (a api) dismissSignal(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Behaviour.Dismiss(r.Context(), id))
}

func (a api) markSignalNormal(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Behaviour.MarkNormal(r.Context(), id))
}

type normalsBody struct {
	Normals []normalBody `json:"normals"`
}

// normals lists what the owner declared normal; what the devices learned is theirs.
func (a api) normals(w http.ResponseWriter, r *http.Request) error {
	ns, err := selectAll(r.Context(), a.DB, func(rows *sql.Rows) (normalBody, error) {
		var (
			n       normalBody
			created int64
		)
		err := rows.Scan(&n.ID, &n.DeviceID, &n.DeviceName, &n.DeviceIP, &n.Kind, &n.Subject, &created)
		n.SubjectName, n.CreatedAt = subjectName(n.Kind, n.Subject), fromMillis(created)
		return n, err
	}, `SELECT n.id, n.device_id, `+store.DeviceLabel+`, `+deviceIP+`, n.kind, n.subject, n.created_at
		FROM normal n JOIN device d ON d.id = n.device_id
		WHERE n.source = ? ORDER BY n.created_at DESC, n.id DESC`, store.NormalOwner)
	if err != nil {
		return fmt.Errorf("read normals: %w", err)
	}
	return ok(w, normalsBody{Normals: ns})
}

func (a api) removeNormal(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Behaviour.Unlearn(r.Context(), id))
}

type behaviourBody struct {
	Sensitivity   *behaviour.Level `json:"sensitivity"`
	DigestHour    *int             `json:"digestHour"`
	RDAP          *bool            `json:"rdap"` // a missing one must not switch off
	WeeklySummary *bool            `json:"weeklySummary"`
}

func (a api) behaviour(w http.ResponseWriter, r *http.Request) error {
	s, err := a.Behaviour.Settings(r.Context())
	if err != nil {
		return err
	}
	return ok(w, behaviourBody{
		Sensitivity: &s.Sensitivity, DigestHour: &s.DigestHour, RDAP: &s.RDAP, WeeklySummary: &s.WeeklySummary,
	})
}

func (a api) setBehaviour(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[behaviourBody](w, r)
	if err != nil {
		return err
	}
	if b.Sensitivity == nil || b.DigestHour == nil || b.RDAP == nil || b.WeeklySummary == nil {
		return badRequest("sensitivity, digestHour, rdap and weeklySummary are required")
	}
	if err := a.Behaviour.SetSettings(r.Context(), behaviour.Settings{
		Sensitivity: *b.Sensitivity, DigestHour: *b.DigestHour, RDAP: *b.RDAP, WeeklySummary: *b.WeeklySummary,
	}); err != nil {
		return err
	}
	return a.behaviour(w, r)
}

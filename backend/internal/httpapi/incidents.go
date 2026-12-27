package httpapi

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

const (
	maxIncidents  = 200
	maxLookups    = 50
	maxDeliveries = 100
)

type incidentBody struct {
	ID         int64     `json:"id"`
	DeviceID   int64     `json:"deviceId"`
	DeviceName string    `json:"deviceName"`
	DeviceIP   string    `json:"deviceIp"`
	Indicator  string    `json:"indicator"`
	ListID     int64     `json:"listId"`
	ListName   string    `json:"listName"` // "" for a removed list
	Class      string    `json:"class"`
	State      string    `json:"state"`
	Count      int64     `json:"count"`
	FirstSeen  time.Time `json:"firstSeen"`
	LastSeen   time.Time `json:"lastSeen"`
	Muted      bool      `json:"muted"`
}

// readIncidents returns at most limit incidents that match cond, latest first.
func (a api) readIncidents(ctx context.Context, limit int, cond string, args ...any) ([]incidentBody, error) {
	names, err := a.listNames(ctx)
	if err != nil {
		return nil, err
	}
	now := a.Now().UnixMilli()
	is, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (incidentBody, error) {
		var (
			i           incidentBody
			first, last int64
			muted       sql.NullInt64
		)
		err := rows.Scan(&i.ID, &i.DeviceID, &i.DeviceName, &i.DeviceIP, &i.Indicator, &i.ListID, &i.Class, &i.State,
			&i.Count, &first, &last, &muted)
		i.FirstSeen, i.LastSeen, i.Muted = fromMillis(first), fromMillis(last), muted.Int64 > now
		i.ListName = names[i.ListID]
		return i, err
	}, `SELECT i.id, i.device_id, d.name, `+deviceIP+`, i.indicator, coalesce(i.list_id, 0), i.class, i.state,
			i.count, i.first_seen, i.last_seen, d.muted_until
		FROM incident i JOIN device d ON d.id = i.device_id
		WHERE `+cond+` ORDER BY i.last_seen DESC, i.id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, fmt.Errorf("read incidents: %w", err)
	}
	return is, nil
}

type incidentsBody struct {
	Incidents []incidentBody `json:"incidents"`
}

func (a api) incidents(w http.ResponseWriter, r *http.Request) error {
	cond, args := "i.state = ?", []any{store.IncidentOpen}
	switch s := r.URL.Query().Get("state"); s {
	case "", store.IncidentOpen:
	case store.IncidentResolved:
		args[0] = s
	case "all":
		cond, args = "true", nil
	default:
		return badRequest("state is open, resolved or all")
	}
	is, err := a.readIncidents(r.Context(), maxIncidents, cond, args...)
	if err != nil {
		return err
	}
	return ok(w, incidentsBody{Incidents: is})
}

type lookupEntry struct {
	TS       time.Time `json:"ts"`
	Name     string    `json:"name"`
	Qtype    string    `json:"qtype"`
	Result   string    `json:"result"`
	Cached   bool      `json:"cached"`
	AnswerIP string    `json:"answerIp"`
}

type deliveryBody struct {
	Channel  string     `json:"channel"`
	State    string     `json:"state"`
	Attempts int        `json:"attempts"`
	Error    string     `json:"error"`
	At       *time.Time `json:"at"` // null until it was sent
}

type incidentDetail struct {
	incidentBody
	Lookups    []lookupEntry  `json:"lookups"`
	Deliveries []deliveryBody `json:"deliveries"`
}

func (a api) incident(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	is, err := a.readIncidents(ctx, 1, "i.id = ?", id)
	if err != nil {
		return err
	}
	if len(is) == 0 {
		return sql.ErrNoRows
	}
	b := incidentDetail{incidentBody: is[0]}
	b.Lookups, err = selectAll(ctx, a.DB, func(rows *sql.Rows) (lookupEntry, error) {
		var (
			l     lookupEntry
			ts    int64
			qtype int
		)
		err := rows.Scan(&ts, &l.Name, &qtype, &l.Result, &l.Cached, &l.AnswerIP)
		l.TS, l.Qtype = fromMillis(ts), qtypeName(qtype)
		return l, err
	}, `SELECT ts, name, qtype, result, cached, answer_ip FROM query
		WHERE device_id = ?1 AND (name = ?2 OR rule = ?2) ORDER BY ts DESC, id DESC LIMIT ?3`,
		b.DeviceID, b.Indicator, maxLookups)
	if err != nil {
		return fmt.Errorf("read an incident's lookups: %w", err)
	}
	b.Deliveries, err = selectAll(ctx, a.DB, func(rows *sql.Rows) (deliveryBody, error) {
		var (
			d  deliveryBody
			at sql.NullInt64
		)
		err := rows.Scan(&d.Channel, &d.State, &d.Attempts, &d.Error, &at)
		d.At = nullTime(at)
		return d, err
	}, `SELECT c.name, d.state, d.attempts, d.error, d.sent_at FROM delivery d JOIN channel c ON c.id = d.channel_id
		WHERE d.incident_id = ? ORDER BY d.id DESC LIMIT ?`, id, maxDeliveries)
	if err != nil {
		return fmt.Errorf("read an incident's deliveries: %w", err)
	}
	return ok(w, b)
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
	return done(w, a.Incidents.Allow(r.Context(), id))
}

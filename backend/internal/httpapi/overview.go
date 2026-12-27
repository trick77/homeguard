package httpapi

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/store"
)

const (
	overviewHours     = 24
	overviewIncidents = 20
	overviewTop       = 8
	// topsFor is how long the top lists are kept: they take a scan of a day's queries (0.5 s at 700k rows), and the UI
	// polls every 5 s.
	topsFor = time.Minute
	// droppedFor is how long lost log entries and threats count: then the last hour's picture is whole again.
	droppedFor = time.Hour
	// upstreamFailedFor is how long a query without an answer counts: long enough to be seen, and a single one is over
	// soon.
	upstreamFailedFor = 10 * time.Minute
)

// States of the overview, the worst one wins.
const (
	stateCalm     = "calm"
	stateDegraded = "degraded" // detection is blind in part, so calm would be a guess
	stateAlarm    = "alarm"
)

type checkBody struct {
	ID    string `json:"id"`
	State string `json:"state"` // ok, warn or bad
	Text  string `json:"text"`
}

type hourBody struct {
	Hour          time.Time `json:"hour"`
	Allowed       int64     `json:"allowed"`
	AdBlocked     int64     `json:"adBlocked"`
	ThreatBlocked int64     `json:"threatBlocked"`
	Cached        int64     `json:"cached"` // part of allowed
}

type totalsBody struct {
	Queries       int64 `json:"queries"`
	AdBlocked     int64 `json:"adBlocked"`
	ThreatBlocked int64 `json:"threatBlocked"`
	Cached        int64 `json:"cached"`
}

type upstreamBody struct {
	Address   string `json:"address"`
	Encrypted bool   `json:"encrypted"`
}

type listCounts struct {
	Total   int `json:"total"` // switched on
	Current int `json:"current"`
	Failed  int `json:"failed"`
}

type overviewBody struct {
	State             string         `json:"state"`
	Checks            []checkBody    `json:"checks"`
	Reasons           []string       `json:"reasons"`
	OpenIncidents     []incidentBody `json:"openIncidents"` // the latest overviewIncidents
	OpenIncidentCount int            `json:"openIncidentCount"`
	OpenDeviceCount   int            `json:"openDeviceCount"` // with an open incident
	Hours             []hourBody     `json:"hours"`
	Totals            totalsBody     `json:"totals"`
	TopDevices        []topDevice    `json:"topDevices"`
	TopBlocked        []topBlocked   `json:"topBlocked"`
	Upstreams         []upstreamBody `json:"upstreams"`
	Lists             listCounts     `json:"lists"`
	Dropped           uint64         `json:"dropped"`
	LastThreatAt      *time.Time     `json:"lastThreatAt"`
	Version           string         `json:"version"`
	StartedAt         time.Time      `json:"startedAt"`
}

func (a api) overview(w http.ResponseWriter, r *http.Request) error {
	ctx, now := r.Context(), a.Now()
	b := overviewBody{State: stateCalm, Upstreams: []upstreamBody{}, Version: a.Version, StartedAt: a.StartedAt.UTC()}
	for _, u := range a.Upstreams {
		s := u.String()
		b.Upstreams = append(b.Upstreams, upstreamBody{Address: s, Encrypted: strings.HasPrefix(s, "https://")})
	}

	ls, err := a.Lists.Lists(ctx)
	if err != nil {
		return err
	}
	b.Lists = countLists(ls)
	if total, last := a.Dropped(); total > 0 && now.Sub(last) < droppedFor {
		b.Dropped = total
	}
	threats, lastLost := a.Incidents.Dropped()
	dns := a.DNS()
	upstreamFailed := dns.Failed > 0 && now.Sub(dns.LastFailed) < upstreamFailedFor
	b.Reasons = blindSpots(ls, b.Dropped > 0, threats > 0 && now.Sub(lastLost) < droppedFor, upstreamFailed)
	if len(b.Reasons) > 0 {
		b.State = stateDegraded
	}

	var (
		open, devices int
		lastThreat    sql.NullInt64
	)
	// The counts apart from the incidents shown, which are cut off.
	if err := a.DB.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE state = ?1),
		count(DISTINCT device_id) FILTER (WHERE state = ?1), max(last_seen) FROM incident`, store.IncidentOpen).
		Scan(&open, &devices, &lastThreat); err != nil {
		return fmt.Errorf("count incidents: %w", err)
	}
	b.OpenIncidentCount, b.OpenDeviceCount, b.LastThreatAt = open, devices, nullTime(lastThreat)
	if open > 0 {
		b.State = stateAlarm
	}
	b.Checks = []checkBody{
		namesCheck(open, devices), listsCheck(b.Lists), upstreamCheck(upstreamFailed, dns.Failed, a.StartedAt),
	}
	if b.OpenIncidents, err = a.readIncidents(ctx, overviewIncidents, "i.state = ?", store.IncidentOpen); err != nil {
		return err
	}
	if b.Hours, b.Totals, err = a.hours(ctx, now); err != nil {
		return err
	}
	if b.TopDevices, b.TopBlocked, err = a.tops(ctx, now); err != nil {
		return err
	}
	return ok(w, b)
}

// topLists is the last answer of tops.
type topLists struct {
	mu      sync.Mutex
	at      time.Time // zero before the first one
	devices []topDevice
	blocked []topBlocked
}

// tops returns the top lists of the last 24 hours, up to topsFor old. The lock is held over the queries, so that
// requests at the same time run them once.
func (a api) tops(ctx context.Context, now time.Time) ([]topDevice, []topBlocked, error) {
	t := a.topLists
	t.mu.Lock()
	defer t.mu.Unlock()
	// Abs: after the clock was set back, a time in the future must not keep the lists until then.
	if now.Sub(t.at).Abs() < topsFor {
		return t.devices, t.blocked, nil
	}
	since := now.Add(-overviewHours * time.Hour).UnixMilli()
	devices, err := a.topDevices(ctx, since)
	if err != nil {
		return nil, nil, err
	}
	blocked, err := a.topBlocked(ctx, since)
	if err != nil {
		return nil, nil, err
	}
	t.at, t.devices, t.blocked = now, devices, blocked
	return devices, blocked, nil
}

func countLists(ls []lists.List) listCounts {
	var c listCounts
	for _, l := range ls {
		if !l.Enabled {
			continue
		}
		c.Total++
		switch {
		case l.Error != "":
			c.Failed++
		case !l.UpdatedAt.IsZero():
			c.Current++
		}
	}
	return c
}

// blindSpots says why no open incident does not mean that nothing happened.
func blindSpots(ls []lists.List, logDropped, threatsDropped, upstreamFailed bool) []string {
	reasons := []string{}
	threatLists := 0
	for _, l := range ls {
		if !l.Enabled || l.Class != filter.Threat {
			continue
		}
		threatLists++
		if l.UpdatedAt.IsZero() {
			reasons = append(reasons, "The threat list "+l.Name+" has never loaded")
		}
	}
	if threatLists == 0 {
		reasons = append(reasons, "No threat list is switched on")
	}
	if logDropped {
		reasons = append(reasons, "Log entries were dropped in the last hour")
	}
	if threatsDropped {
		reasons = append(reasons, "Threats were dropped in the last hour, incidents may be missing")
	}
	if upstreamFailed {
		reasons = append(reasons, "An upstream did not answer in the last 10 minutes")
	}
	return reasons
}

func namesCheck(open, devices int) checkBody {
	if open == 0 {
		return checkBody{ID: "names", State: "ok", Text: "Names: no lookup of a known threat"}
	}
	return checkBody{ID: "names", State: "bad", Text: "Names: " + counted(open, "open incident") + " on " +
		counted(devices, "device")}
}

func listsCheck(c listCounts) checkBody {
	if c.Total == 0 {
		return checkBody{ID: "lists", State: "warn", Text: "Lists: none switched on"}
	}
	b := checkBody{ID: "lists", State: "ok", Text: fmt.Sprintf("Lists: %d of %d up to date", c.Current, c.Total)}
	if c.Failed > 0 {
		b.State = "warn"
		b.Text += ", " + counted(c.Failed, "download") + " failed"
	}
	return b
}

// upstreamCheck names the n queries that got no answer since the start while the last of them is recent.
func upstreamCheck(failed bool, n uint64, since time.Time) checkBody {
	if !failed {
		return checkBody{ID: "upstream", State: "ok", Text: "Upstream: answering"}
	}
	noun := "queries"
	if n == 1 {
		noun = "query"
	}
	return checkBody{ID: "upstream", State: "warn", Text: fmt.Sprintf("Upstream: %d %s got no answer since %s",
		n, noun, since.Local().Format("2 Jan 15:04"))}
}

func counted(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// hours returns the last 24 hours, the running one last, and their sum.
func (a api) hours(ctx context.Context, now time.Time) ([]hourBody, totalsBody, error) {
	const hour = int64(time.Hour / time.Millisecond)
	ms := now.UnixMilli()
	first := ms - ms%hour - (overviewHours-1)*hour
	hours := make([]hourBody, overviewHours)
	for i := range hours {
		hours[i].Hour = fromMillis(first + int64(i)*hour)
	}
	type bucket struct {
		hour, count int64
		result      string
		cached      bool
	}
	bs, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (bucket, error) {
		var b bucket
		err := rows.Scan(&b.hour, &b.result, &b.cached, &b.count)
		return b, err
	}, `SELECT hour, result, cached, count FROM query_hour WHERE hour >= ? AND hour < ?`, first, first+overviewHours*hour)
	if err != nil {
		return nil, totalsBody{}, fmt.Errorf("read hours: %w", err)
	}
	var t totalsBody
	for _, b := range bs {
		h := &hours[(b.hour-first)/hour]
		t.Queries += b.count
		switch b.result {
		case store.ResultAdBlocked:
			h.AdBlocked += b.count
			t.AdBlocked += b.count
		case store.ResultThreatBlocked:
			h.ThreatBlocked += b.count
			t.ThreatBlocked += b.count
		default:
			h.Allowed += b.count
			if b.cached {
				h.Cached += b.count
				t.Cached += b.count
			}
		}
	}
	return hours, t, nil
}

func (a api) topDevices(ctx context.Context, since int64) ([]topDevice, error) {
	ds, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (topDevice, error) {
		var d topDevice
		err := rows.Scan(&d.ID, &d.Name, &d.IP, &d.Queries, &d.Blocked)
		return d, err
	}, `SELECT d.id, d.name, `+deviceIP+`, t.queries, t.blocked
		FROM (SELECT device_id, count(*) AS queries, count(*) FILTER (WHERE result <> ?1) AS blocked
			FROM query WHERE ts >= ?2 AND device_id IS NOT NULL
			GROUP BY device_id ORDER BY queries DESC, device_id LIMIT ?3) t
		JOIN device d ON d.id = t.device_id ORDER BY t.queries DESC, d.id`,
		store.ResultAllowed, since, overviewTop)
	if err != nil {
		return nil, fmt.Errorf("read top devices: %w", err)
	}
	return ds, nil
}

func (a api) topBlocked(ctx context.Context, since int64) ([]topBlocked, error) {
	ns, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (topBlocked, error) {
		var (
			n      topBlocked
			result string
		)
		err := rows.Scan(&n.Name, &result, &n.Count)
		n.Class = store.ClassAds
		if result == store.ResultThreatBlocked {
			n.Class = store.ClassThreat
		}
		return n, err
	}, `SELECT name, result, count(*) AS n FROM query WHERE ts >= ? AND result <> ?
		GROUP BY name, result ORDER BY n DESC, name, result LIMIT ?`, since, store.ResultAllowed, overviewTop)
	if err != nil {
		return nil, fmt.Errorf("read top blocked names: %w", err)
	}
	return ns, nil
}

package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/stats"
	"github.com/trick77/homeguard/internal/store"
)

const (
	overviewHours     = 24
	overviewIncidents = 20
	overviewTop       = 8

	overviewSuggestions = 3
	// topsFor is how long the top lists are kept: they add up a day's counters, and every open page asks twice in 5 s.
	topsFor = time.Minute
	// droppedFor is how long lost threats count, as lost log entries do: then the last hour's picture is whole again.
	droppedFor = time.Hour
)

// States of the overview, the worst one wins.
const (
	stateCalm     = "calm"
	statePaused   = "paused"   // nothing is blocked, but detection goes on
	stateDegraded = "degraded" // detection is blind in part, so calm would be a guess
	stateNotice   = "notice"   // something looks unusual, but it is no incident
	stateAlarm    = "alarm"
)

type checkBody struct {
	ID    string `json:"id"`
	State string `json:"state"` // ok, warn or bad
	Text  string `json:"text"`
}

type stepBody struct {
	Start         time.Time `json:"start"`
	Allowed       int64     `json:"allowed"`
	Blocked       int64     `json:"blocked"` // without being a threat
	ThreatBlocked int64     `json:"threatBlocked"`
	Cached        int64     `json:"cached"`    // part of allowed
	Estimated     bool      `json:"estimated"` // see stats.Slot.Spread
}

type totalsBody struct {
	Queries       int64 `json:"queries"`
	Blocked       int64 `json:"blocked"` // as in stepBody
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
	Rules   int `json:"rules"` // of all of them, one on two lists counts twice
}

type overviewBody struct {
	State             string         `json:"state"`
	PausedUntil       *time.Time     `json:"pausedUntil"`    // null: blocking is on
	PausedPolicies    []pausedPolicy `json:"pausedPolicies"` // whose own pause is running; no part of state
	Checks            []checkBody    `json:"checks"`
	Reasons           []string       `json:"reasons"`       // why detection is limited, in every state
	OpenIncidents     []incidentBody `json:"openIncidents"` // the latest overviewIncidents
	OpenIncidentCount int            `json:"openIncidentCount"`

	OpenBehaviourIncidentCount int `json:"openBehaviourIncidentCount"` // those of kind behaviour

	OpenDeviceCount   int            `json:"openDeviceCount"` // with an open incident
	OpenSignalCount   int            `json:"openSignalCount"` // this and the next two: only signals that count
	SignalDeviceCount int            `json:"signalDeviceCount"`
	LatestSignal      *signalBody    `json:"latestSignal"`      // null for none open
	DampedSignalCount int            `json:"dampedSignalCount"` // open as well
	Summary           *summaryBody   `json:"summary"`           // of the last full week, null without one
	LearningDevices   int            `json:"learningDevices"`   // of those seen within deviceAge
	WatchedDevices    int            `json:"watchedDevices"`    // the others of them
	StepMinutes       int            `json:"stepMinutes"`       // the span of a step
	Steps             []stepBody     `json:"steps"`             // from the first of the last 24 hours, the running one last
	Marks             []markBody     `json:"marks"`             // what stood out within steps
	Suggestions       []suggestion   `json:"suggestions"`       // the latest overviewSuggestions; no part of state
	SuggestionCount   int            `json:"suggestionCount"`   // all of them
	Totals            totalsBody     `json:"totals"`
	Engine            engineBody     `json:"engine"`
	TopDevices        []topDevice    `json:"topDevices"`
	TopBlocked        []topBlocked   `json:"topBlocked"`
	Upstreams         []upstreamBody `json:"upstreams"`
	PublicAddress     publicAddrBody `json:"publicAddress"`
	Lists             listCounts     `json:"lists"`
	Dropped           uint64         `json:"dropped"`
	LastThreatAt      *time.Time     `json:"lastThreatAt"`
	Version           string         `json:"version"`
	NewVersion        string         `json:"newVersion"` // "" for none known
	StartedAt         time.Time      `json:"startedAt"`
}

func (a api) overview(w http.ResponseWriter, r *http.Request) error {
	ctx, now := r.Context(), a.Now()
	b := overviewBody{Upstreams: []upstreamBody{}, Version: a.Version, StartedAt: a.StartedAt.UTC()}
	newer, err := a.Update.State(ctx)
	if err != nil {
		return err
	}
	if newer.Available {
		b.NewVersion = newer.Latest
	}
	if b.PublicAddress, err = a.publicAddress(ctx); err != nil {
		return err
	}
	ups, err := a.DNSConf.Upstreams(ctx)
	if err != nil {
		return err
	}
	for _, u := range ups {
		b.Upstreams = append(b.Upstreams, upstreamBody{Address: u.String(), Encrypted: u.Encrypted()})
	}

	ls, err := a.Lists.Lists(ctx)
	if err != nil {
		return err
	}
	b.Lists = countLists(ls)
	b.Dropped, _ = a.Dropped()
	if b.Reasons, err = a.reasons(ctx, ls); err != nil {
		return err
	}

	var (
		open, openDevices  int // open incidents, and their devices
		names, nameDevices int // those of kind list
		unusual            int // devices with an open incident of kind behaviour
		lastThreat         sql.NullInt64
	)
	// The counts apart from the incidents shown, which are cut off.
	if err := a.DB.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE state = ?1),
		count(DISTINCT device_id) FILTER (WHERE state = ?1),
		count(*) FILTER (WHERE state = ?1 AND kind = ?2),
		count(DISTINCT device_id) FILTER (WHERE state = ?1 AND kind = ?2),
		count(DISTINCT device_id) FILTER (WHERE state = ?1 AND kind = ?3),
		max(`+incidentAsked+`) FILTER (WHERE kind = ?2) FROM incident i`,
		store.IncidentOpen, store.IncidentKindList, store.IncidentKindBehaviour).
		Scan(&open, &openDevices, &names, &nameDevices, &unusual, &lastThreat); err != nil {
		return fmt.Errorf("count incidents: %w", err)
	}
	b.OpenIncidentCount, b.OpenDeviceCount, b.LastThreatAt = open, openDevices, nullTime(lastThreat)
	b.OpenBehaviourIncidentCount = open - names // there are only the two kinds
	if err := a.readBehaviour(ctx, &b, now); err != nil {
		return err
	}
	until, err := a.DNSConf.Pause(ctx)
	if err != nil {
		return err
	}
	b.PausedUntil = optional(until)
	if b.PausedPolicies, err = a.pausedPolicies(ctx); err != nil {
		return err
	}
	b.State = overviewState(b)
	stats := a.DNS()
	limited, err := a.rateLimitCheck(ctx, stats)
	if err != nil {
		return err
	}
	b.Checks = []checkBody{
		blockingCheck(b.PausedUntil != nil, b.PausedPolicies), namesCheck(names, nameDevices), listsCheck(b.Lists),
		upstreamCheck(stats.FailedLately), limited, behaviourCheck(b, unusual),
	}
	silent, err := a.Silent.List(ctx)
	if err != nil {
		return err
	}
	// No reason for limited detection: a printer that never asks would leave it so for ever.
	if c, some := silentCheck(silent); some {
		b.Checks = append(b.Checks, c)
	}
	if b.Summary, err = a.latestSummary(ctx, now); err != nil {
		return err
	}
	b.OpenIncidents, err = a.readIncidents(ctx, overviewIncidents, incidentsLatest, nil, "i.state = ?", store.IncidentOpen)
	if err != nil {
		return err
	}
	if b.Suggestions, b.SuggestionCount, err = a.suggestions(ctx, now); err != nil {
		return err
	}
	b.StepMinutes = int(store.Slot / time.Minute)
	if b.Steps, b.Totals, err = a.steps(ctx, now); err != nil {
		return err
	}
	first := b.Steps[0].Start
	// Up to the end of the running hour, not only of the running step.
	if b.Marks, err = a.marks(ctx, first, first.Add(overviewHours*time.Hour)); err != nil {
		return err
	}
	top, err := a.tops(ctx, now, first, overviewHours*time.Hour)
	if err != nil {
		return err
	}
	b.TopDevices, b.TopBlocked = top.devices, top.blocked
	if b.Engine, err = a.engine(ctx, now); err != nil {
		return err
	}
	return ok(w, b)
}

// suggestions returns which devices may well be another one, and how many there are. One not seen for long is left out:
// the device list does not show it either.
func (a api) suggestions(ctx context.Context, now time.Time) ([]suggestion, int, error) {
	count := 0
	out, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (suggestion, error) {
		var (
			s    suggestion
			last int64
		)
		err := rows.Scan(&s.ID, &s.Name, &s.Address, &s.SameAs.ID, &s.SameAs.Name, &s.SameAddress, &last, &s.SameAs.Why,
			&s.Held, &count)
		s.SameAs.LastSeen = fromMillis(last)
		return s, err
	}, `SELECT d.id, `+store.DeviceLabel+`, `+deviceIP+`, o.id, `+sameAsLabel+`,
			coalesce((SELECT ip FROM device_addr WHERE device_id = o.id ORDER BY `+store.AddrOrder+` LIMIT 1), ''),
			o.last_seen, d.same_as_why,
			coalesce(d.frozen_at, d.banned_at, o.frozen_at, o.banned_at) IS NOT NULL
				OR coalesce(d.policy_id, ?1) <> ?1 OR coalesce(o.policy_id, ?1) <> ?1
				OR max(coalesce(d.muted_until, 0), coalesce(o.muted_until, 0)) > ?4
				OR EXISTS (SELECT 1 FROM normal n WHERE n.device_id IN (d.id, o.id) AND n.source = 'owner'),
			count(*) OVER ()
		FROM device d JOIN device o ON o.id = d.same_as WHERE d.last_seen >= ?2
		-- Not by when they asked: they would change places under the owner's hand, and a merge is for good.
		ORDER BY d.first_seen DESC, d.id DESC LIMIT ?3`,
		filter.DefaultPolicy, now.Add(-deviceAge).UnixMilli(), overviewSuggestions, now.UnixMilli())
	if err != nil {
		return nil, 0, fmt.Errorf("read suggested devices: %w", err)
	}
	return out, count, nil
}

// readBehaviour fills in the open signals and how many devices are watched.
func (a api) readBehaviour(ctx context.Context, b *overviewBody, now time.Time) error {
	var signals, signalDevices, damped, learning, watched int
	if err := a.DB.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE `+signalCounts+`),
		count(DISTINCT device_id) FILTER (WHERE `+signalCounts+`), count(*) FILTER (WHERE damped = 1)
		FROM signal s WHERE state = ?`, store.SignalOpen).Scan(&signals, &signalDevices, &damped); err != nil {
		return fmt.Errorf("count signals: %w", err)
	}
	b.OpenSignalCount, b.SignalDeviceCount, b.DampedSignalCount = signals, signalDevices, damped
	latest, err := a.readSignals(ctx, 1, signalsLatest, nil, "s.state = ? AND "+signalCounts, store.SignalOpen)
	if err != nil {
		return err
	}
	if len(latest) > 0 {
		b.LatestSignal = &latest[0]
	}
	if err := a.DB.QueryRowContext(ctx, `SELECT count(*) - count(learned_at), count(learned_at) FROM device
		WHERE last_seen >= ?`, now.Add(-deviceAge).UnixMilli()).Scan(&learning, &watched); err != nil {
		return fmt.Errorf("count devices: %w", err)
	}
	b.LearningDevices, b.WatchedDevices = learning, watched
	return nil
}

// latestSummary returns the summary of the last full week, nil without one: the UI calls it last week, an older one
// would pass for it.
func (a api) latestSummary(ctx context.Context, now time.Time) (*summaryBody, error) {
	now = now.In(time.Local) // as the engine counts its weeks
	y, m, d := now.Date()
	// Noon exists on every day, midnight does not.
	monday := time.Date(y, m, d-(int(now.Weekday())+6)%7-7, 12, 0, 0, 0, time.Local)
	y, m, d = monday.Date()
	var facts string
	b := summaryBody{Week: monday.Format(time.DateOnly)}
	err := a.DB.QueryRowContext(ctx, `SELECT facts, text FROM summary WHERE week = ?`, y*10000+int(m)*100+d).
		Scan(&facts, &b.Text)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(facts), &b.Facts)
	}
	if err != nil {
		return nil, fmt.Errorf("read the weekly summary: %w", err)
	}
	return &b, nil
}

func overviewState(b overviewBody) string {
	switch {
	case b.OpenIncidentCount > 0:
		return stateAlarm
	case b.OpenSignalCount > 0:
		return stateNotice
	case len(b.Reasons) > 0:
		return stateDegraded
	case b.PausedUntil != nil:
		return statePaused
	}
	return stateCalm
}

// topLists is the last answer of tops that was not empty.
type topLists struct {
	mu    sync.Mutex
	at    time.Time // zero before the first one
	since int64
	tops  tops
}

// forget has the next request add them up anew.
func (t *topLists) forget() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.at = time.Time{}
}

type tops struct {
	devices []topDevice
	blocked []topBlocked
	oldest  *time.Time // the first hour they have, nil: none
}

// tops returns the top lists of what was asked from first on, the start of the steps shown: the UI relates them to the
// totals of those. span is what the steps cover, a key of topLists. They are up to topsFor old. The lock is held over
// the queries, so that requests at the same time run them once.
func (a api) tops(ctx context.Context, now, first time.Time, span time.Duration) (tops, error) {
	t, since, until := a.topLists[span], first.UnixMilli(), first.Add(span).UnixMilli()
	t.mu.Lock()
	defer t.mu.Unlock()
	// Abs: after the clock was set back, a time in the future must not keep the lists until then.
	if t.since == since && now.Sub(t.at).Abs() < topsFor {
		return t.tops, nil
	}
	var (
		got    tops
		oldest sql.NullInt64
		err    error
	)
	if got.devices, err = a.topDevices(ctx, since, until); err != nil {
		return tops{}, err
	}
	if got.blocked, err = a.topBlocked(ctx, since, until); err != nil {
		return tops{}, err
	}
	if err := a.DB.QueryRowContext(ctx, oldestTopStatement, since, until).Scan(&oldest); err != nil {
		return tops{}, fmt.Errorf("read the start of the top lists: %w", err)
	}
	got.oldest = nullTime(oldest)
	// Empty ones cost nothing to read, and kept they would deny a fresh start's first queries for a minute.
	if len(got.devices) > 0 || len(got.blocked) > 0 {
		t.at, t.since, t.tops = now, since, got
	}
	return got, nil
}

func countLists(ls []lists.List) listCounts {
	var c listCounts
	for _, l := range ls {
		if !l.Enabled {
			continue
		}
		c.Total++
		c.Rules += l.Rules
		switch {
		case l.Pasted: // no download that could fail
			c.Current++
		case l.Error != "":
			c.Failed++
		case !l.UpdatedAt.IsZero():
			c.Current++
		}
	}
	return c
}

// reasons says why detection is limited, never nil. ls are all lists.
func (a api) reasons(ctx context.Context, ls []lists.List) ([]string, error) {
	model, err := a.modelState(ctx)
	if err != nil {
		return nil, err
	}
	logs, _ := a.Dropped()
	threats, lastLost := a.Incidents.Dropped()
	unwatched, _ := a.Behaviour.Dropped()
	stats := a.DNS()
	reasons := blindSpots(ls, logs > 0, threats > 0 && a.Now().Sub(lastLost) < droppedFor, unwatched > 0,
		stats.FailedLately > 0, stats.LimitedLately)
	if s := unratedReason(model.Status); s != "" {
		reasons = append(reasons, s)
	}
	return reasons, nil
}

// blindSpots says why no open incident does not mean that nothing happened. limited is the queries that the rate limit
// dropped lately: they reach neither the filter nor the log.
func blindSpots(
	ls []lists.List, logDropped, threatsDropped, behaviourDropped, upstreamFailed bool, limited uint64,
) []string {
	reasons := []string{}
	threatLists := 0
	for _, l := range ls {
		if !l.Enabled || l.Class != filter.Threat {
			continue
		}
		threatLists++
		if l.UpdatedAt.IsZero() && !l.Pasted {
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
	if behaviourDropped {
		reasons = append(reasons, "Behaviour events were lost in the last hour")
	}
	if upstreamFailed {
		reasons = append(reasons, "An upstream did not answer in the last 10 minutes")
	}
	if limited > 0 {
		reasons = append(reasons, "The rate limit dropped "+countedQueries(limited)+" in the last 10 minutes, unseen")
	}
	return reasons
}

// blockingCheck tells of the pause of all blocking, else of the policies that are paused.
func blockingCheck(paused bool, policies []pausedPolicy) checkBody {
	switch {
	case paused:
		return checkBody{ID: "blocking", State: "warn", Text: "Blocking: paused"}
	case len(policies) == 1:
		return checkBody{ID: "blocking", State: "warn", Text: "Blocking is paused for profile " + policies[0].Name + "."}
	case len(policies) > 1:
		return checkBody{ID: "blocking", State: "warn", Text: "Blocking is paused for " +
			counted(len(policies), "profile") + "."}
	}
	return checkBody{ID: "blocking", State: "ok", Text: "Blocking: on"}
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

// upstreamCheck names the n queries of dnsproxy.Stats.FailedLately.
func upstreamCheck(n uint64) checkBody {
	if n == 0 {
		return checkBody{ID: "upstream", State: "ok", Text: "Upstream: answering"}
	}
	return checkBody{ID: "upstream", State: "warn", Text: "Upstream: " + countedQueries(n) +
		" got no answer in the last 10 minutes"}
}

func countedQueries(n uint64) string {
	if n == 1 {
		return "1 query"
	}
	return fmt.Sprintf("%d queries", n)
}

// rateLimitCheck names the device slowed down last, by its address while it has no name.
func (a api) rateLimitCheck(ctx context.Context, s dnsproxy.Stats) (checkBody, error) {
	if s.LimitedLately == 0 {
		return checkBody{ID: "rate_limit", State: "ok", Text: "Rate limit: nobody slowed down"}, nil
	}
	ip := s.LastLimited.Unmap().WithZone("").String() // as device_addr has it
	name, err := a.deviceName(ctx, ip)
	if err != nil {
		return checkBody{}, err
	}
	if name == "" {
		name = ip
	}
	return checkBody{ID: "rate_limit", State: "warn", Text: "Rate limit: " + name + " was slowed down, " +
		countedQueries(s.LimitedLately) + " dropped in the last 10 minutes"}, nil
}

// behaviourCheck tells of the devices with an open behaviour incident, else of the open signals that count, and in any
// case of the damped ones.
func behaviourCheck(b overviewBody, incidentDevices int) checkBody {
	c := checkBody{ID: "behaviour"}
	damped := counted(b.DampedSignalCount, "signal")
	switch {
	case incidentDevices == 1:
		c.State, c.Text = "bad", "Behaviour: 1 device shows several signals"
	case incidentDevices > 1:
		c.State, c.Text = "bad", fmt.Sprintf("Behaviour: %d devices show several signals", incidentDevices)
	case b.OpenSignalCount > 0:
		c.State, c.Text = "warn", "Behaviour: "+counted(b.OpenSignalCount, "signal")+" on "+
			counted(b.SignalDeviceCount, "device")
		damped = strconv.Itoa(b.DampedSignalCount) // signals are what the line is about already
	case b.WatchedDevices+b.LearningDevices == 0:
		c.State, c.Text = "ok", "Behaviour: no device seen yet"
	case b.WatchedDevices == 0:
		c.State, c.Text = "ok", "Behaviour: "+counted(b.LearningDevices, "device")+" still learning"
	default:
		c.State, c.Text = "ok", "Behaviour: watching "+counted(b.WatchedDevices, "device")
		if b.LearningDevices > 0 {
			c.Text += fmt.Sprintf(", %d still learning", b.LearningDevices)
		}
	}
	if b.DampedSignalCount > 0 {
		c.Text += ", " + damped + " rated likely harmless"
	}
	return c
}

func counted(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// steps returns the 10-minute steps of the last 24 hours, the running hour included, up to the running step, and their
// sum.
func (a api) steps(ctx context.Context, now time.Time) ([]stepBody, totalsBody, error) {
	now = now.UTC()
	slots, err := stats.ReadSlots(ctx, a.DB, now.Truncate(time.Hour).Add(-(overviewHours-1)*time.Hour), endOfSlot(now))
	if err != nil {
		return nil, totalsBody{}, fmt.Errorf("read steps: %w", err)
	}
	steps := make([]stepBody, 0, len(slots))
	var t totalsBody
	for _, s := range slots {
		steps = append(steps, stepBody{
			Start: s.Start, Allowed: s.Allowed, Blocked: s.Blocked, ThreatBlocked: s.ThreatBlocked, Cached: s.Cached,
			Estimated: s.Spread,
		})
		t.Queries += s.Allowed + s.Blocked + s.ThreatBlocked
		t.Blocked += s.Blocked
		t.ThreatBlocked += s.ThreatBlocked
		t.Cached += s.Cached
	}
	return steps, t, nil
}

// The top lists come from the hourly counters, never from the query log: scanning a day of it took 3 s on a gateway,
// and the page waits for the answer. topDevicesStatement names its index, for the grouping the planner may prefer
// device_hour_device. They end where the steps do: hours counted while the clock was ahead lie in the future, and the
// totals leave them out.
const topDevicesStatement = `SELECT d.id, ` + store.DeviceLabel + `, ` + deviceIP + `, t.queries, t.blocked
	FROM (SELECT device_id, sum(queries) AS queries, sum(blocked) AS blocked
		FROM device_hour NOT INDEXED WHERE hour >= ?1 AND hour < ?2
		GROUP BY device_id ORDER BY sum(queries) DESC, device_id LIMIT ?3) t
	JOIN device d ON d.id = t.device_id ORDER BY t.queries DESC, d.id`

// Of both tables: a deleted device takes its hours along.
const oldestTopStatement = `SELECT min(hour) FROM (
	SELECT min(hour) AS hour FROM device_hour NOT INDEXED WHERE hour >= ?1 AND hour < ?2
	UNION ALL SELECT min(hour) FROM blocked_hour WHERE hour >= ?1 AND hour < ?2)`

func (a api) topDevices(ctx context.Context, since, until int64) ([]topDevice, error) {
	ds, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (topDevice, error) {
		var d topDevice
		err := rows.Scan(&d.ID, &d.Name, &d.IP, &d.Queries, &d.Blocked)
		return d, err
	}, topDevicesStatement, since, until, overviewTop)
	if err != nil {
		return nil, fmt.Errorf("read top devices: %w", err)
	}
	return ds, nil
}

const topBlockedStatement = `SELECT name, result, sum(count) AS n FROM blocked_hour
	WHERE hour >= ?1 AND hour < ?2 GROUP BY name, result ORDER BY n DESC, name, result LIMIT ?3`

func (a api) topBlocked(ctx context.Context, since, until int64) ([]topBlocked, error) {
	ns, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (topBlocked, error) {
		var (
			n      topBlocked
			result string
		)
		err := rows.Scan(&n.Name, &result, &n.Count)
		n.Class = store.ClassNuisance
		if result == store.ResultThreatBlocked {
			n.Class = store.ClassThreat
		}
		return n, err
	}, topBlockedStatement, since, until, overviewTop)
	if err != nil {
		return nil, fmt.Errorf("read top blocked names: %w", err)
	}
	return ns, nil
}

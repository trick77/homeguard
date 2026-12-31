package httpapi

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/stats"
	"github.com/trick77/homeguard/internal/store"
)

const (
	overviewLogDays = 30
	overviewMarks   = 20 // incidents, and as many signals
)

// engineBody is what the server itself is doing. Series are oldest first.
type engineBody struct {
	PerMinute    []uint64 `json:"perMinute"` // of the last 30 full minutes, those since the start
	CacheEntries int      `json:"cacheEntries"`
	CacheSize    int      `json:"cacheSize"`
	CacheBytes   int64    `json:"cacheBytes"`   // estimated
	CacheHistory []int64  `json:"cacheHistory"` // cacheBytes every 10 minutes of the last 24 hours, since the start
	storedFigures
}

// storedFigures are those of the engine that are read from the database, up to topsFor old.
type storedFigures struct {
	UpstreamMedianMs *int64     `json:"upstreamMedianMs"` // a time class as the next two, null: nothing measured
	UpstreamP95Ms    *int64     `json:"upstreamP95Ms"`
	UpstreamHours    []*int64   `json:"upstreamHours"` // the median of each of the last 24 hours, the running one last
	LogQueries       int64      `json:"logQueries"`    // the hour of the oldest one counts in full
	LogSince         *time.Time `json:"logSince"`      // null: the log is empty
	LogDays          []int64    `json:"logDays"`       // queries per 24 hours, the last ones end with the running hour
	DatabaseBytes    int64      `json:"databaseBytes"`
}

// keptFigures is the last answer of storedFigures that was not empty.
type keptFigures struct {
	mu      sync.Mutex
	at      time.Time // zero before the first one
	figures storedFigures
}

func (a api) engine(ctx context.Context, now time.Time) (engineBody, error) {
	figures, err := a.storedFigures(ctx, now)
	if err != nil {
		return engineBody{}, err
	}
	st, act := a.DNS(), a.Activity()
	return engineBody{
		PerMinute: orEmpty(act.PerMinute), CacheEntries: st.CacheEntries, CacheSize: st.CacheSize,
		CacheBytes: act.CacheBytes, CacheHistory: orEmpty(act.CacheHistory), storedFigures: figures,
	}, nil
}

// orEmpty is s, never nil: the UI expects [] for none.
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// storedFigures keeps what it read as tops does.
func (a api) storedFigures(ctx context.Context, now time.Time) (storedFigures, error) {
	k := a.keptFigures
	k.mu.Lock()
	defer k.mu.Unlock()
	if now.Sub(k.at).Abs() < topsFor {
		return k.figures, nil
	}
	f, err := a.readFigures(ctx, now)
	if err != nil {
		return storedFigures{}, err
	}
	if f.LogQueries > 0 || len(f.LogDays) > 0 {
		k.at, k.figures = now, f
	}
	return f, nil
}

func (a api) readFigures(ctx context.Context, now time.Time) (storedFigures, error) {
	f := storedFigures{UpstreamHours: make([]*int64, 0, overviewHours)}
	until := now.UTC().Truncate(time.Hour).Add(time.Hour) // the current hour included
	times, medians, err := stats.ReadUpstreamTimes(ctx, a.DB, until.Add(-overviewHours*time.Hour), until)
	if err != nil {
		return f, fmt.Errorf("read the upstreams' times: %w", err)
	}
	f.UpstreamMedianMs, f.UpstreamP95Ms = timeClass(times.Median), timeClass(times.P95)
	for _, ms := range medians {
		f.UpstreamHours = append(f.UpstreamHours, timeClass(ms))
	}
	if f.LogDays, err = a.logDays(ctx, until); err != nil {
		return f, err
	}
	var (
		oldest         sql.NullInt64
		queries, bytes int64
	)
	if err := a.DB.QueryRowContext(ctx, `SELECT min(ts) FROM query`).Scan(&oldest); err != nil {
		return f, fmt.Errorf("read the start of the query log: %w", err)
	}
	f.LogSince = nullTime(oldest)
	if oldest.Valid {
		// The hourly counts, not the rows: a month of them is millions, and the request would wait for the scan.
		if err := a.DB.QueryRowContext(ctx, `SELECT coalesce(sum(count), 0) FROM query_hour WHERE hour >= ?`,
			oldest.Int64-oldest.Int64%time.Hour.Milliseconds()).Scan(&queries); err != nil {
			return f, fmt.Errorf("count the query log: %w", err)
		}
	}
	// Without the free pages: the file does not shrink when old rows go.
	if err := a.DB.QueryRowContext(ctx, `SELECT (page_count - freelist_count) * page_size
		FROM pragma_page_count, pragma_freelist_count, pragma_page_size`).Scan(&bytes); err != nil {
		return f, fmt.Errorf("read the database's size: %w", err)
	}
	f.LogQueries, f.DatabaseBytes = queries, bytes
	return f, nil
}

// logDays returns the queries of each of the last overviewLogDays spans of 24 hours before until, without the leading
// ones from before the first data.
func (a api) logDays(ctx context.Context, until time.Time) ([]int64, error) {
	first := until.Add(-overviewLogDays * day).UnixMilli()
	type span struct{ i, count int64 }
	spans, err := selectAll(ctx, a.DB, func(rows *sql.Rows) (span, error) {
		var s span
		err := rows.Scan(&s.i, &s.count)
		return s, err
	}, `SELECT (hour - ?1) / ?2 AS i, sum(count) FROM query_hour WHERE hour >= ?1 AND hour < ?3 GROUP BY i ORDER BY i`,
		first, day.Milliseconds(), until.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("read the queries per day: %w", err)
	}
	if len(spans) == 0 {
		return []int64{}, nil
	}
	days := make([]int64, overviewLogDays)
	for _, s := range spans {
		days[s.i] = s.count
	}
	return days[spans[0].i:], nil
}

// Kinds of a mark.
const (
	markThreat    = "threat"
	markBehaviour = "behaviour"
	markSignal    = "signal"
)

// markBody is something that stood out, on the time axis of the hours.
type markBody struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	DeviceID   int64     `json:"deviceId"`
	DeviceName string    `json:"deviceName"`
	DeviceIP   string    `json:"deviceIp"`
	Text       string    `json:"text"`
	Blocked    bool      `json:"blocked"` // a threat of which nothing got through
}

// marks returns the latest incidents and signals last seen since <= t < until, oldest first.
func (a api) marks(ctx context.Context, since, until time.Time) ([]markBody, error) {
	from, to := since.UnixMilli(), until.UnixMilli()
	is, err := a.readIncidents(ctx, overviewMarks, incidentsLatest, nil,
		incidentAsked+" >= ? AND "+incidentAsked+" < ?", from, to)
	if err != nil {
		return nil, err
	}
	// The states are named, not those left out: that takes the index.
	ss, err := a.readSignals(ctx, overviewMarks, signalsLatest, nil,
		"s.state IN (?, ?, ?) AND s.last_seen >= ? AND s.last_seen < ? AND "+signalCounts,
		store.SignalOpen, store.SignalEscalated, store.SignalExpired, from, to)
	if err != nil {
		return nil, err
	}
	marks := make([]markBody, 0, len(is)+len(ss))
	for _, i := range is {
		m := markBody{i.asked(), markThreat, i.DeviceID, i.DeviceName, i.DeviceIP, i.Indicator, !i.Passed && !i.found()}
		if i.Kind == store.IncidentKindBehaviour {
			m.Kind, m.Text, m.Blocked = markBehaviour, "Shows several unusual signals", false
		}
		marks = append(marks, m)
	}
	for _, s := range ss {
		marks = append(marks, markBody{s.LastSeen, markSignal, s.DeviceID, s.DeviceName, s.DeviceIP, s.Reason, false})
	}
	slices.SortStableFunc(marks, func(a, b markBody) int { return cmp.Compare(a.At.UnixMilli(), b.At.UnixMilli()) })
	return marks, nil
}

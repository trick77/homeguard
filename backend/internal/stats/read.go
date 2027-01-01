package stats

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

// Times is how long answers took, as time classes (see store.TimeClasses); 0: nothing measured.
type Times struct{ Median, P95 int64 }

// Hour is one hour of the report.
type Hour struct {
	Start                   time.Time
	FromCache, FromUpstream int64           // answers
	UpstreamClasses         map[int64]int64 // answers from an upstream by time class but for a route's, nil: none
	UpstreamClass           int64           // the median of them, 0: none
	Limited                 int64           // queries the rate limit dropped

	Allowed, Blocked, ThreatBlocked int64 // queries; only from Read
}

// Count is how often a query type or a response code, by its number, came up.
type Count struct {
	Key   int
	Count int64
}

// ListCount is how often a list blocked. ListID 0 is the owner's own rules.
type ListCount struct {
	ListID int64
	Threat bool
	Count  int64
}

// UpstreamCount is what one upstream was asked. Median is a time class, 0: it never answered.
type UpstreamCount struct {
	Route           int64 // the DNS route it was asked for, 0 for none
	Address         string
	Queries, Failed int64
	Median          int64
}

// ClientCount is how many queries of a client the rate limit dropped.
type ClientCount struct {
	Address string
	Count   int64
}

// Report is the statistics of a range of hours.
type Report struct {
	Hours                   []Hour // every hour of the range, oldest first, also empty ones
	FromCache, FromUpstream int64
	FromRoutes              int64 // the part of FromUpstream a DNS route's resolvers answered
	Cache                   Times
	Upstream                Times           // without FromRoutes: more routed names are no slower upstream
	Types, Codes            []Count         // all, most frequent first
	Names                   []NameCount     // the 10 most asked
	Lists                   []ListCount     // most blocks first
	Upstreams               []UpstreamCount // by address
	Limited                 int64
	TopLimited              *ClientCount // the address dropped most, never the rest; nil: none
	// The oldest hour with data in the range per source; the zero time for none. The sources began at different times.
	SinceAnswers, SinceNames, SinceUpstreams time.Time
}

// Read reports the hours since <= hour < until; both are truncated to the hour. The names in hidden, normalized, and
// all below them are left out of Names, and of nothing else.
func Read(ctx context.Context, db *sql.DB, since, until time.Time, hidden []string) (Report, error) {
	r, err := newReader(ctx, db, since, until)
	if err != nil || len(r.Hours) == 0 {
		return r.Report, err
	}
	if err := r.readQueries(ctx); err != nil {
		return Report{}, fmt.Errorf("read queries: %w", err)
	}
	if err := r.readTotals(ctx); err != nil {
		return Report{}, fmt.Errorf("read totals: %w", err)
	}
	if err := r.readNames(ctx, hidden); err != nil {
		return Report{}, fmt.Errorf("read names: %w", err)
	}
	return r.Report, nil
}

// ReadUpstreamTimes returns how long the answers from an upstream took over the hours of Read, and the median time class
// of each, 0 for none. Without the names, by far the most rows.
func ReadUpstreamTimes(ctx context.Context, db *sql.DB, since, until time.Time) (Times, []int64, error) {
	r, err := newReader(ctx, db, since, until)
	if err != nil {
		return Times{}, nil, err
	}
	medians := make([]int64, len(r.Hours))
	for i, h := range r.Hours {
		medians[i] = h.UpstreamClass
	}
	return r.Upstream, medians, nil
}

type reader struct {
	Report
	db           *sql.DB
	since, until time.Time
}

// newReader returns a reader that has what readHours reads.
func newReader(ctx context.Context, db *sql.DB, since, until time.Time) (*reader, error) {
	r := &reader{db: db, since: since.Truncate(time.Hour), until: until.Truncate(time.Hour)}
	for start := r.since; start.Before(r.until); start = start.Add(time.Hour) {
		r.Hours = append(r.Hours, Hour{Start: start})
	}
	if len(r.Hours) == 0 {
		return r, nil
	}
	if err := r.readHours(ctx); err != nil {
		return &reader{}, fmt.Errorf("read hours: %w", err)
	}
	return r, nil
}

// topNames is how many of the most asked names a report has.
const topNames = 10

// The queries, their first two parameters are the range. Each names its kinds, the first column of the primary key: without
// them it would walk the rows of all names.
const (
	hoursQuery = `SELECT hour, kind, CASE kind WHEN 'limited' THEN '' ELSE key END AS k, sum(count) FROM stat_hour
		WHERE kind IN ('time_cache', 'time_upstream', 'limited') AND hour >= ? AND hour < ? GROUP BY hour, kind, k`
	totalsQuery = `SELECT kind, key, sum(count), min(hour) FROM stat_hour
		WHERE kind IN ('qtype', 'rcode', 'blocked', 'blocked_threats', 'upstream_queries', 'upstream_failed',
			'upstream_time', 'limited') AND hour >= ? AND hour < ?
		GROUP BY kind, key ORDER BY kind, key`
	namesQuery = `SELECT key, sum(count) FROM stat_hour WHERE kind = 'name' AND hour >= ? AND hour < ?
		GROUP BY key ORDER BY sum(count) DESC, key LIMIT ?`
	sinceNamesQuery = `SELECT hour FROM stat_hour WHERE kind = 'name' AND hour >= ? AND hour < ? ORDER BY hour LIMIT 1`
	queriesQuery    = `SELECT hour, result, count FROM query_hour WHERE hour >= ? AND hour < ?`
)

// readQueries reads how many queries of each hour were allowed and blocked.
func (r *reader) readQueries(ctx context.Context) error {
	return r.query(ctx, queriesQuery, func(rows *sql.Rows) error {
		var hour, n int64
		var result string
		if err := rows.Scan(&hour, &result, &n); err != nil {
			return err
		}
		h := &r.Hours[(hour-r.since.UnixMilli())/time.Hour.Milliseconds()]
		switch result {
		case store.ResultAllowed:
			h.Allowed += n
		case store.ResultBlocked:
			h.Blocked += n
		case store.ResultThreatBlocked:
			h.ThreatBlocked += n
		}
		return nil
	})
}

// readHours reads what the report has per hour. Its totals are added up here, not read again: the collectors write in
// between, and the hours would not match them.
func (r *reader) readHours(ctx context.Context) error {
	cache := make(classes)
	upstream := make(classes)
	perHour := make([]classes, len(r.Hours)) // of the answers from an upstream
	err := r.query(ctx, hoursQuery,
		func(rows *sql.Rows) error {
			var hour, n int64
			var kind, key string
			if err := rows.Scan(&hour, &kind, &key, &n); err != nil {
				return err
			}
			i := int((hour - r.since.UnixMilli()) / time.Hour.Milliseconds())
			h := &r.Hours[i]
			if kind == store.StatLimited {
				h.Limited += n
				r.Limited += n
				r.oldest(&r.SinceUpstreams, hour)
				return nil
			}
			route, key := store.SplitRoutedKey(key)
			class, ok := number(key)
			if !ok {
				return nil
			}
			r.oldest(&r.SinceAnswers, hour)
			if kind == store.StatTimeCache {
				h.FromCache += n
				r.FromCache += n
				cache[class] += n
				return nil
			}
			h.FromUpstream += n
			r.FromUpstream += n
			if route != 0 {
				r.FromRoutes += n
				return nil
			}
			upstream[class] += n
			if perHour[i] == nil {
				perHour[i] = make(classes)
			}
			perHour[i][class] += n
			return nil
		})
	if err != nil {
		return err
	}
	for i, c := range perHour {
		r.Hours[i].UpstreamClasses, r.Hours[i].UpstreamClass = c, c.percentile(50)
	}
	r.Cache = Times{Median: cache.percentile(50), P95: cache.percentile(95)}
	r.Upstream = Times{Median: upstream.percentile(50), P95: upstream.percentile(95)}
	return nil
}

// readTotals reads what the report has only for the whole range, but for the names.
func (r *reader) readTotals(ctx context.Context) error {
	upstreams := make(map[string]*UpstreamCount)
	times := make(map[string]classes)
	upstream := func(address string) *UpstreamCount {
		u := upstreams[address]
		if u == nil {
			u = &UpstreamCount{}
			u.Route, u.Address = store.SplitRoutedKey(address)
			upstreams[address] = u
		}
		return u
	}
	err := r.query(ctx, totalsQuery,
		func(rows *sql.Rows) error {
			var kind, key string
			var n, first int64
			if err := rows.Scan(&kind, &key, &n, &first); err != nil {
				return err
			}
			switch kind {
			case store.StatUpstreamQueries:
				upstream(key).Queries = n
			case store.StatUpstreamFailed:
				upstream(key).Failed = n
			case store.StatUpstreamTime:
				address, class, _ := strings.Cut(key, "\t")
				ms, ok := number(class)
				if !ok {
					return nil
				}
				upstream(address)
				if times[address] == nil {
					times[address] = make(classes)
				}
				times[address][ms] += n
			case store.StatLimited:
				// Rows come by key: the first of equal ones stays.
				if key != "" && (r.TopLimited == nil || n > r.TopLimited.Count) {
					r.TopLimited = &ClientCount{Address: key, Count: n}
				}
			default:
				id, ok := number(key)
				if !ok {
					return nil
				}
				switch kind {
				case store.StatQtype:
					r.Types = append(r.Types, Count{Key: int(id), Count: n})
				case store.StatRcode:
					r.Codes = append(r.Codes, Count{Key: int(id), Count: n})
				case store.StatBlocked, store.StatBlockedThreats:
					r.Lists = append(r.Lists, ListCount{ListID: id, Threat: kind == store.StatBlockedThreats, Count: n})
				default:
					return nil
				}
				r.oldest(&r.SinceAnswers, first)
				return nil
			}
			r.oldest(&r.SinceUpstreams, first)
			return nil
		})
	if err != nil {
		return err
	}
	byCount := func(a, b Count) int { return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Key, b.Key)) }
	slices.SortFunc(r.Types, byCount)
	slices.SortFunc(r.Codes, byCount)
	// Stable: the kind blocked was read before the threats one, so it stays first of an equal pair.
	slices.SortStableFunc(r.Lists, func(a, b ListCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.ListID, b.ListID))
	})
	for _, address := range slices.Sorted(maps.Keys(upstreams)) {
		u := upstreams[address]
		u.Median = times[address].percentile(50)
		r.Upstreams = append(r.Upstreams, *u)
	}
	return nil
}

func (r *reader) readNames(ctx context.Context, hidden []string) error {
	if err := r.readTopNames(ctx, hidden); err != nil {
		return err
	}
	// Also without a name left to show: hidden ones are data too.
	return r.query(ctx, sinceNamesQuery,
		func(rows *sql.Rows) error {
			var hour int64
			if err := rows.Scan(&hour); err != nil {
				return err
			}
			r.oldest(&r.SinceNames, hour)
			return nil
		})
}

func (r *reader) readTopNames(ctx context.Context, hidden []string) error {
	limit := topNames // SQLite sorts far less with one
	if len(hidden) > 0 {
		limit = -1
	}
	rows, err := r.db.QueryContext(ctx, namesQuery, r.since.UnixMilli(), r.until.UnixMilli(), limit)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for len(r.Names) < topNames && rows.Next() {
		var n NameCount
		if err := rows.Scan(&n.Name, &n.Count); err != nil {
			return err
		}
		if !covered(n.Name, hidden) {
			r.Names = append(r.Names, n)
		}
	}
	return rows.Err()
}

// covered reports whether name is one of domains or below one.
func covered(name string, domains []string) bool {
	return slices.ContainsFunc(domains, func(d string) bool {
		rest, ok := strings.CutSuffix(name, d)
		return ok && (rest == "" || strings.HasSuffix(rest, "."))
	})
}

// query runs a query whose two parameters are the range and hands every row to scan.
func (r *reader) query(ctx context.Context, query string, scan func(*sql.Rows) error) error {
	rows, err := r.db.QueryContext(ctx, query, r.since.UnixMilli(), r.until.UnixMilli())
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// oldest moves t back to hour if that is earlier, in the location the range was given in.
func (r *reader) oldest(t *time.Time, hour int64) {
	if at := time.UnixMilli(hour).In(r.since.Location()); t.IsZero() || at.Before(*t) {
		*t = at
	}
}

// number parses a key that is a number; false for anything else.
func number(key string) (int64, bool) {
	n, err := strconv.ParseInt(key, 10, 64)
	return n, err == nil && n >= 0
}

// classes is how many answers each time class has.
type classes map[int64]int64

// percentile returns the class in which the answer of rank ceil(p% of all) lies, 0 without any.
func (c classes) percentile(p int64) int64 {
	var total int64
	for _, n := range c {
		total += n
	}
	rank := (total*p + 99) / 100
	for _, class := range slices.Sorted(maps.Keys(c)) {
		if rank -= c[class]; rank <= 0 {
			return class
		}
	}
	return 0
}

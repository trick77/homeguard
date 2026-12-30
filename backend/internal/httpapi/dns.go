package httpapi

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
)

const (
	day = 24 * time.Hour
	// cacheMatches is how many answers a search of the cache shows.
	cacheMatches = 50
	// maxName is the longest name there is.
	maxName = 253
)

// Proxy is what the API needs of the running DNS server besides its counters.
type Proxy interface {
	ClearCache()
	SearchCache(text string, limit int) (matches int, entries []dnsproxy.CacheEntry)
	RemoveCacheEntry(name string, qtype uint16) int
	RemoveCacheMatching(text string) int
	LookupRewrite(name string) []dnsproxy.Rewrite
	LookupDecoy(policy int64, name string) string
	LookupSafeSearch(policy int64, name string) dnsproxy.SafeSearchOutcome
	LookupService(policy int64, name string) (domain string, freeUntil time.Time)
}

type pauseBody struct {
	Until *time.Time `json:"until"` // null: not paused
}

func (a api) pause(w http.ResponseWriter, r *http.Request) error {
	until, err := a.DNSConf.Pause(r.Context())
	if err != nil {
		return err
	}
	return ok(w, pauseBody{Until: optional(until)})
}

type setPauseBody struct {
	Minutes int `json:"minutes"`
}

func (a api) setPause(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[setPauseBody](w, r)
	if err != nil {
		return err
	}
	until, err := a.DNSConf.SetPause(r.Context(), b.Minutes)
	if err != nil {
		return err
	}
	return ok(w, pauseBody{Until: optional(until)})
}

func (a api) resume(w http.ResponseWriter, r *http.Request) error {
	if err := a.DNSConf.Resume(r.Context()); err != nil {
		return err
	}
	return ok(w, pauseBody{})
}

// dnsSettings are pointers: a missing one must not reset its setting.
type dnsSettings struct {
	RateLimit       *int     `json:"rateLimit"`       // queries per second and address, 0 for none
	RateLimitExempt []string `json:"rateLimitExempt"` // addresses and networks
	CacheSize       *int     `json:"cacheSize"`       // entries, 0 for no cache
	CacheMinTTL     *int     `json:"cacheMinTtl"`     // seconds
	CacheMaxTTL     *int     `json:"cacheMaxTtl"`     // seconds
	CacheOptimistic *bool    `json:"cacheOptimistic"`
	KeepQueriesDays *int     `json:"keepQueriesDays"`
	KeepHistoryDays *int     `json:"keepHistoryDays"`

	RebindProtection *bool `json:"rebindProtection"`
}

type dnsBody struct {
	dnsSettings
	QueryRows    int64 `json:"queryRows"`    // about how many the query log has
	CacheEntries int   `json:"cacheEntries"` // now
}

func (a api) dns(w http.ResponseWriter, r *http.Request) error {
	s, err := a.DNSConf.Settings(r.Context())
	if err != nil {
		return err
	}
	rows, err := a.queryRows(r.Context())
	if err != nil {
		return err
	}
	minTTL, maxTTL := int(s.CacheMinTTL/time.Second), int(s.CacheMaxTTL/time.Second)
	queries, history := int(s.KeepQueries/day), int(s.KeepHistory/day)
	return ok(w, dnsBody{
		dnsSettings: dnsSettings{
			RateLimit: &s.RateLimit, RateLimitExempt: exemptions(s.RateLimitExempt), CacheSize: &s.CacheSize,
			CacheMinTTL: &minTTL, CacheMaxTTL: &maxTTL, CacheOptimistic: &s.CacheOptimistic,
			KeepQueriesDays: &queries, KeepHistoryDays: &history, RebindProtection: &s.RebindProtection,
		},
		QueryRows: rows, CacheEntries: a.DNS().CacheEntries,
	})
}

// queryRows estimates the size of the query log: ids only go up and rows leave at the old end, so few are missing in
// between. A count(*) reads tens of millions of rows. min and max apart: SQLite scans the table for both in one SELECT.
func (a api) queryRows(ctx context.Context) (int64, error) {
	var n int64
	if err := a.DB.QueryRowContext(ctx, `SELECT coalesce((SELECT max(id) FROM query) - (SELECT min(id) FROM query) + 1, 0)`).
		Scan(&n); err != nil {
		return 0, fmt.Errorf("estimate the query log: %w", err)
	}
	return n, nil
}

// exemptions writes a single address without its prefix length, as the owner enters it.
func exemptions(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		if p.IsSingleIP() {
			out = append(out, p.Addr().String())
		} else {
			out = append(out, p.String())
		}
	}
	return out
}

func (a api) setDNS(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[dnsSettings](w, r)
	if err != nil {
		return err
	}
	if b.RateLimit == nil || b.RateLimitExempt == nil || b.CacheSize == nil || b.CacheMinTTL == nil ||
		b.CacheMaxTTL == nil || b.CacheOptimistic == nil || b.KeepQueriesDays == nil || b.KeepHistoryDays == nil ||
		b.RebindProtection == nil {
		return badRequest("rateLimit, rateLimitExempt, cacheSize, cacheMinTtl, cacheMaxTtl, cacheOptimistic, " +
			"keepQueriesDays, keepHistoryDays and rebindProtection are required")
	}
	exempt, err := dnsconf.ParseExempt(b.RateLimitExempt)
	if err != nil {
		return err
	}
	if err := a.DNSConf.SetSettings(r.Context(), dnsconf.Settings{
		RateLimit: *b.RateLimit, RateLimitExempt: exempt, CacheSize: *b.CacheSize,
		CacheMinTTL: times(*b.CacheMinTTL, time.Second), CacheMaxTTL: times(*b.CacheMaxTTL, time.Second),
		CacheOptimistic: *b.CacheOptimistic,
		KeepQueries:     times(*b.KeepQueriesDays, day), KeepHistory: times(*b.KeepHistoryDays, day),
		RebindProtection: *b.RebindProtection,
	}); err != nil {
		return err
	}
	return a.dns(w, r)
}

// times is n units. One that overflows is -1, which no setting takes: wrapped around it could pass for a good value.
func times(n int, unit time.Duration) time.Duration {
	if limit := math.MaxInt64 / int64(unit); int64(n) > limit || int64(n) < -limit {
		return -1
	}
	return time.Duration(n) * unit
}

func (a api) clearCache(w http.ResponseWriter, _ *http.Request) error {
	a.Proxy.ClearCache()
	return done(w, nil)
}

type cacheEntryBody struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Answer  string `json:"answer"` // "" for a negative one
	More    int    `json:"more"`   // further records
	State   string `json:"state"`
	Seconds int    `json:"seconds"` // left, for a stale one since it expired
}

type cacheSearchBody struct {
	Matches int              `json:"matches"` // all of them
	Entries []cacheEntryBody `json:"entries"` // the first cacheMatches
}

func (a api) searchCache(w http.ResponseWriter, r *http.Request) error {
	text, err := namePart(r.URL.Query(), "search")
	if err != nil {
		return err
	}
	matches, entries := a.Proxy.SearchCache(text, cacheMatches)
	b := cacheSearchBody{Matches: matches, Entries: make([]cacheEntryBody, 0, len(entries))}
	for _, e := range entries {
		b.Entries = append(b.Entries, cacheEntryBody{
			Name: e.Name, Type: qtypeName(int(e.Qtype)), Answer: e.Answer, More: e.More, State: e.State, Seconds: e.Seconds,
		})
	}
	return ok(w, b)
}

type removedBody struct {
	Removed int `json:"removed"`
}

// removeCached forgets one answer, or all whose name contains a text.
func (a api) removeCached(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	one, matching := q.Has("name") || q.Has("type"), q.Has("search")
	if one == matching {
		return badRequest("either name and type or search is needed")
	}
	if matching {
		text, err := namePart(q, "search") // never empty: that would match everything
		if err != nil {
			return err
		}
		return ok(w, removedBody{Removed: a.Proxy.RemoveCacheMatching(text)})
	}
	name, err := namePart(q, "name")
	if err != nil {
		return err
	}
	qtype, known := parseQtype(q.Get("type"))
	if !known {
		return badRequest("type is not a query type")
	}
	return ok(w, removedBody{Removed: a.Proxy.RemoveCacheEntry(name, qtype)})
}

// namePart reads a name or a part of one from a parameter, normalized. It need not be a valid domain.
func namePart(q url.Values, param string) (string, error) {
	s := filter.Normalize(strings.TrimSpace(q.Get(param)))
	if s == "" || len(s) > maxName {
		return "", badRequest(fmt.Sprintf("%s is 1 to %d characters", param, maxName))
	}
	return s, nil
}

// parseQtype is the reverse of qtypeName.
func parseQtype(s string) (qtype uint16, known bool) {
	if t, found := dns.StringToType[s]; found {
		return t, true
	}
	number, found := strings.CutPrefix(s, "TYPE")
	if !found {
		return 0, false
	}
	n, err := strconv.ParseUint(number, 10, 16)
	return uint16(n), err == nil
}

type rewriteBody struct {
	ID     int64  `json:"id"`
	Domain string `json:"domain"`
	Answer string `json:"answer"`
}

type rewritesBody struct {
	Rewrites []rewriteBody `json:"rewrites"`
}

func (a api) rewrites(w http.ResponseWriter, r *http.Request) error {
	rs, err := a.DNSConf.Rewrites(r.Context())
	if err != nil {
		return err
	}
	b := rewritesBody{Rewrites: make([]rewriteBody, 0, len(rs))}
	for _, rw := range rs {
		b.Rewrites = append(b.Rewrites, rewriteBody(rw))
	}
	return ok(w, b)
}

type addRewriteBody struct {
	Domain string `json:"domain"`
	Answer string `json:"answer"`
}

func (a api) addRewrite(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[addRewriteBody](w, r)
	if err != nil {
		return err
	}
	rw, err := a.DNSConf.AddRewrite(r.Context(), b.Domain, b.Answer)
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusCreated, rewriteBody(rw))
	return nil
}

func (a api) removeRewrite(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.DNSConf.RemoveRewrite(r.Context(), id))
}

type decoyBody struct {
	ID   int64  `json:"id"`
	Name string `json:"name"` // covers everything below it too
}

type decoysBody struct {
	Decoys []decoyBody `json:"decoys"`
}

func (a api) decoys(w http.ResponseWriter, r *http.Request) error {
	ds, err := a.DNSConf.Decoys(r.Context())
	if err != nil {
		return err
	}
	b := decoysBody{Decoys: make([]decoyBody, 0, len(ds))}
	for _, d := range ds {
		b.Decoys = append(b.Decoys, decoyBody(d))
	}
	return ok(w, b)
}

type addDecoyBody struct {
	Name string `json:"name"`
}

func (a api) addDecoy(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[addDecoyBody](w, r)
	if err != nil {
		return err
	}
	d, err := a.DNSConf.AddDecoy(r.Context(), b.Name)
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusCreated, decoyBody(d))
	return nil
}

func (a api) removeDecoy(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.DNSConf.RemoveDecoy(r.Context(), id))
}

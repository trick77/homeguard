package httpapi

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/stats"
	"github.com/trick77/homeguard/internal/store"
)

// statisticsTop is how many query types and response codes are named, the rest is summed up as "other".
const statisticsTop = 6

type sinceBody struct { // null: no data in the range
	Answers   *time.Time `json:"answers"`
	Names     *time.Time `json:"names"`
	Upstreams *time.Time `json:"upstreams"`
	Tops      *time.Time `json:"tops"` // of topDevices and topBlocked
}

type cacheStatsBody struct {
	Entries      int    `json:"entries"`
	Size         int    `json:"size"`
	Evicted      uint64 `json:"evicted"` // this and the next two: since the server's start
	ServedStale  uint64 `json:"servedStale"`
	Refreshed    uint64 `json:"refreshed"`
	FromCache    int64  `json:"fromCache"` // this and the next: in the range
	FromUpstream int64  `json:"fromUpstream"`
	FromRoutes   int64  `json:"fromRoutes"` // the part of fromUpstream by a DNS route, in none of the times
}

type bucketBody struct {
	Start           time.Time    `json:"start"`
	Allowed         int64        `json:"allowed"` // this and the next two: queries
	Blocked         int64        `json:"blocked"` // without being a threat
	ThreatBlocked   int64        `json:"threatBlocked"`
	FromCache       int64        `json:"fromCache"`
	FromUpstream    int64        `json:"fromUpstream"`
	UpstreamClassMs *int64       `json:"upstreamClassMs"` // a time class as all below, null: nothing measured
	UpstreamClasses []classCount `json:"upstreamClasses"` // of fromUpstream but for the DNS routes, the fastest first, without empty ones
	Limited         int64        `json:"limited"`
}

type classCount struct {
	Ms    int64 `json:"ms"` // the class's upper bound, store.TimeOver: above the last
	Count int64 `json:"count"`
}

type timesBody struct {
	MedianMs *int64 `json:"medianMs"`
	P95Ms    *int64 `json:"p95Ms"`
}

type responseTimeBody struct {
	Cache    timesBody `json:"cache"`
	Upstream timesBody `json:"upstream"`
}

type typeCount struct {
	Type  string `json:"type"`
	Count int64  `json:"count"`
}

type codeCount struct {
	Code  string `json:"code"`
	Count int64  `json:"count"`
}

type nameCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

type listCount struct {
	ID    int64        `json:"id"`   // 0: the owner's own rules, negative: see noList and unusedLists
	Name  string       `json:"name"` // "" for those
	Class filter.Class `json:"class"`
	Count int64        `json:"count"`
}

// noList maps the ids that stand for no list to those in the API: the stored ones are too large for a number in
// JavaScript.
var noList = map[int64]int64{
	store.StatSafeSearchID: -1,
	store.StatFrozenID:     -2,
	store.StatOwnDNSID:     -3,
	store.StatServiceID:    -4,
	store.StatBannedID:     -6, // -5 is unusedLists
	store.StatRebindID:     -7,
}

// unusedLists is the id of the lists switched off or removed since, summed up per class: without them the rows would
// not add up to what was blocked.
const unusedLists = -5

type upstreamStatsBody struct {
	upstreamBody
	Route    string `json:"route,omitempty"` // the name of the DNS route it is of, missing for the usual ones
	Queries  int64  `json:"queries"`
	Failed   int64  `json:"failed"`
	MedianMs *int64 `json:"medianMs"`
}

type clientCount struct {
	Address string `json:"address"`
	Count   int64  `json:"count"`
}

type rateLimitBody struct {
	Dropped int64        `json:"dropped"`
	Top     *clientCount `json:"top"` // null: none
}

type statisticsBody struct {
	StepMinutes  int                 `json:"stepMinutes"` // the span of a bucket
	StartedAt    time.Time           `json:"startedAt"`
	Since        sinceBody           `json:"since"`
	Cache        cacheStatsBody      `json:"cache"`
	Buckets      []bucketBody        `json:"buckets"` // every step of the range, the running one last
	ResponseTime responseTimeBody    `json:"responseTime"`
	Types        []typeCount         `json:"types"`
	Codes        []codeCount         `json:"codes"`
	TopNames     []nameCount         `json:"topNames"`
	HiddenNames  []string            `json:"hiddenNames"` // left out of topNames, with everything below them
	TopDevices   []topDevice         `json:"topDevices"`
	TopBlocked   []topBlocked        `json:"topBlocked"`
	Lists        []listCount         `json:"lists"`
	Upstreams    []upstreamStatsBody `json:"upstreams"`
	RateLimit    rateLimitBody       `json:"rateLimit"`
}

// statistics reads the counters only, those per hour and for the steps of 24 hours those per 10 minutes, never the query
// log: a scan of 30 days would take many seconds.
func (a api) statistics(w http.ResponseWriter, r *http.Request) error {
	span, step := day, store.Slot
	if q := r.URL.Query(); q.Has("range") {
		switch q.Get("range") {
		case "24h":
		case "7d":
			span, step = 7*day, time.Hour
		case "30d":
			span, step = 30*day, time.Hour
		default:
			return badRequest("range is 24h, 7d or 30d")
		}
	}
	asked := a.Now().UTC()
	until := asked.Truncate(time.Hour).Add(time.Hour) // the current hour included
	hidden, err := a.DNSConf.HiddenNames(r.Context())
	if err != nil {
		return err
	}
	rep, err := stats.Read(r.Context(), a.DB, until.Add(-span), until, hidden)
	if err != nil {
		return fmt.Errorf("read the statistics: %w", err)
	}
	buckets := make([]bucketBody, 0, len(rep.Hours))
	if step == store.Slot {
		slots, err := stats.ReadSlots(r.Context(), a.DB, until.Add(-span), endOfSlot(asked))
		if err != nil {
			return fmt.Errorf("read the statistics: %w", err)
		}
		for _, s := range slots {
			buckets = append(buckets, bucketBody{
				Start: s.Start.UTC(), Allowed: s.Allowed, Blocked: s.Blocked, ThreatBlocked: s.ThreatBlocked,
				FromCache: s.FromCache, FromUpstream: s.FromUpstream,
				UpstreamClassMs: timeClass(s.UpstreamClass), UpstreamClasses: classCounts(s.UpstreamClasses), Limited: s.Limited,
			})
		}
	} else {
		for _, h := range rep.Hours {
			buckets = append(buckets, bucketBody{
				Start: h.Start.UTC(), Allowed: h.Allowed, Blocked: h.Blocked, ThreatBlocked: h.ThreatBlocked,
				FromCache: h.FromCache, FromUpstream: h.FromUpstream,
				UpstreamClassMs: timeClass(h.UpstreamClass), UpstreamClasses: classCounts(h.UpstreamClasses), Limited: h.Limited,
			})
		}
	}
	top, err := a.tops(r.Context(), asked, until.Add(-span), span)
	if err != nil {
		return err
	}
	ls, err := a.Lists.Lists(r.Context())
	if err != nil {
		return err
	}
	ups, err := a.DNSConf.Upstreams(r.Context())
	if err != nil {
		return err
	}
	routes, err := a.Lists.Routes(r.Context())
	if err != nil {
		return err
	}
	now := a.DNS()
	b := statisticsBody{
		StepMinutes: int(step / time.Minute), StartedAt: a.StartedAt.UTC(),
		Since: sinceBody{
			Answers: optional(rep.SinceAnswers), Names: optional(rep.SinceNames), Upstreams: optional(rep.SinceUpstreams),
			Tops: top.oldest,
		},
		Cache: cacheStatsBody{
			Entries: now.CacheEntries, Size: now.CacheSize, Evicted: now.Evicted, ServedStale: now.ServedStale,
			Refreshed: now.Refreshed, FromCache: rep.FromCache, FromUpstream: rep.FromUpstream,
			FromRoutes: rep.FromRoutes,
		},
		Buckets:      buckets,
		ResponseTime: responseTimeBody{Cache: newTimesBody(rep.Cache), Upstream: newTimesBody(rep.Upstream)},
		Types:        []typeCount{},
		Codes:        []codeCount{},
		TopNames:     make([]nameCount, 0, len(rep.Names)),
		HiddenNames:  hidden,
		TopDevices:   top.devices,
		TopBlocked:   top.blocked,
		Lists:        listCountsOf(ls, rep.Lists),
		Upstreams:    upstreamStats(ups, routes, rep.Upstreams),
		RateLimit:    rateLimitBody{Dropped: rep.Limited},
	}
	for _, c := range topCounts(rep.Types, qtypeName) {
		b.Types = append(b.Types, typeCount{Type: c.Name, Count: c.Count})
	}
	for _, c := range topCounts(rep.Codes, rcodeName) {
		b.Codes = append(b.Codes, codeCount{Code: c.Name, Count: c.Count})
	}
	for _, n := range rep.Names {
		b.TopNames = append(b.TopNames, nameCount(n))
	}
	if t := rep.TopLimited; t != nil {
		b.RateLimit.Top = &clientCount{Address: t.Address, Count: t.Count}
	}
	return ok(w, b)
}

func (a api) hideName(w http.ResponseWriter, r *http.Request) error {
	return done(w, a.DNSConf.HideName(r.Context(), r.PathValue("name")))
}

func (a api) showName(w http.ResponseWriter, r *http.Request) error {
	return done(w, a.DNSConf.ShowName(r.Context(), r.PathValue("name")))
}

// endOfSlot is where the 10 minutes that now is in end.
func endOfSlot(now time.Time) time.Time { return now.Truncate(store.Slot).Add(store.Slot) }

func classCounts(classes map[int64]int64) []classCount {
	out := make([]classCount, 0, len(classes))
	for _, ms := range slices.Sorted(maps.Keys(classes)) {
		if n := classes[ms]; n > 0 {
			out = append(out, classCount{Ms: ms, Count: n})
		}
	}
	return out
}

// topCounts names the first statisticsTop of cs, which are the most frequent, and sums up the rest.
func topCounts(cs []stats.Count, name func(int) string) []nameCount {
	var out []nameCount
	var rest int64
	for i, c := range cs {
		if i < statisticsTop {
			out = append(out, nameCount{Name: name(c.Key), Count: c.Count})
		} else {
			rest += c.Count
		}
	}
	if rest > 0 {
		out = append(out, nameCount{Name: "other", Count: rest})
	}
	return out
}

// listCountsOf has a row per list in use and per source that is no list, in the order of counts, then those of
// unusedLists.
func listCountsOf(ls []lists.List, counts []stats.ListCount) []listCount {
	names := make(map[int64]string, len(ls)) // of those in use
	for _, l := range ls {
		if l.Enabled {
			names[l.ID] = l.Name
		}
	}
	out := make([]listCount, 0, len(counts))
	unused := make(map[filter.Class]int64)
	for _, c := range counts {
		class := filter.Nuisance
		if c.Threat {
			class = filter.Threat
		}
		id, special := noList[c.ListID]
		if !special {
			id = c.ListID
		}
		name, used := names[id]
		if id > 0 && !used {
			unused[class] += c.Count
			continue
		}
		out = append(out, listCount{ID: id, Name: name, Class: class, Count: c.Count})
	}
	for _, class := range []filter.Class{filter.Threat, filter.Nuisance} {
		if n := unused[class]; n > 0 {
			out = append(out, listCount{ID: unusedLists, Class: class, Count: n})
		}
	}
	return out
}

// upstreamStats has a row per configured upstream, then one per resolver of each DNS route. Those of one route, or of
// none, that are shown alike are counted as one, so they share a row.
func upstreamStats(
	configured []dnsconf.Upstream, routes []lists.Route, counts []stats.UpstreamCount,
) []upstreamStatsBody {
	type key struct {
		route   int64
		address string
	}
	byKey := make(map[key]stats.UpstreamCount, len(counts))
	for _, c := range counts {
		byKey[key{c.Route, c.Address}] = c
	}
	out := make([]upstreamStatsBody, 0, len(configured))
	seen := make(map[key]bool, len(configured))
	add := func(route int64, name string, u dnsproxy.Upstream) {
		k := key{route, u.String()}
		if seen[k] {
			return
		}
		seen[k] = true
		c := byKey[k]
		out = append(out, upstreamStatsBody{
			upstreamBody: upstreamBody{Address: k.address, Encrypted: u.Encrypted()}, Route: name,
			Queries: c.Queries, Failed: c.Failed, MedianMs: timeClass(c.Median),
		})
	}
	for _, u := range configured {
		add(0, "", u.Upstream)
	}
	for _, r := range routes {
		for _, u := range r.Upstreams {
			add(r.ID, r.Name, u.Upstream)
		}
	}
	return out
}

func newTimesBody(t stats.Times) timesBody {
	return timesBody{MedianMs: timeClass(t.Median), P95Ms: timeClass(t.P95)}
}

// timeClass is a time class, or null in JSON for nothing measured.
func timeClass(ms int64) *int64 {
	if ms == 0 {
		return nil
	}
	return &ms
}

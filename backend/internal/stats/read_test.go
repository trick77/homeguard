package stats

import (
	"database/sql"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

func insert(t *testing.T, db *sql.DB, hour int, kind, key string, n int64) {
	t.Helper()
	exec(t, db, `INSERT INTO stat_hour (hour, kind, key, count) VALUES (?, ?, ?, ?)`,
		t0.Add(time.Duration(hour)*time.Hour).UnixMilli(), kind, key, n)
}

func read(t *testing.T, db *sql.DB, since, until time.Time, hidden ...string) Report {
	t.Helper()
	r, err := Read(t.Context(), db, since, until, hidden)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %+v, want %+v", what, got, want)
	}
}

func TestReadEmpty(t *testing.T) {
	db := openDB(t)
	equal(t, "report", read(t, db, t0.Add(time.Minute), t0.Add(2*time.Hour+time.Minute)),
		Report{Hours: []Hour{{Start: t0}, {Start: t0.Add(time.Hour)}}})
	equal(t, "report of no hour", read(t, db, t0, t0.Add(time.Minute)), Report{})
}

func TestReadHoursAndTimes(t *testing.T) {
	db := openDB(t)
	for _, hour := range []int{-1, 3} { // outside the range
		insert(t, db, hour, store.StatTimeCache, "1", 1000)
		insert(t, db, hour, store.StatLimited, "", 1000)
	}
	insert(t, db, 0, store.StatTimeCache, "1", 19)
	insert(t, db, 2, store.StatTimeCache, "5", 1)
	insert(t, db, 1, store.StatTimeUpstream, "20", 2)
	insert(t, db, 1, store.StatTimeUpstream, "100", 1)
	insert(t, db, 1, store.StatTimeUpstream, "broken", 50)
	insert(t, db, 2, store.StatTimeUpstream, "100", 1)
	insert(t, db, 2, store.StatTimeUpstream, "5001", 2)
	insert(t, db, 1, store.StatLimited, "192.0.2.1", 2)
	insert(t, db, 2, store.StatLimited, "192.0.2.1", 2)
	insert(t, db, 1, store.StatLimited, "192.0.2.2", 3)
	insert(t, db, 2, store.StatLimited, "", 9)

	r := read(t, db, t0, t0.Add(3*time.Hour))
	equal(t, "hours", r.Hours, []Hour{
		{Start: t0, FromCache: 19},
		{
			Start: t0.Add(time.Hour), FromUpstream: 3, UpstreamClasses: map[int64]int64{20: 2, 100: 1}, UpstreamClass: 20,
			Limited: 5,
		},
		{
			Start: t0.Add(2 * time.Hour), FromCache: 1, FromUpstream: 3, UpstreamClasses: map[int64]int64{100: 1, 5001: 2},
			UpstreamClass: 5001, Limited: 11,
		},
	})
	equal(t, "from cache", r.FromCache, int64(20))
	equal(t, "from upstream", r.FromUpstream, int64(6))
	equal(t, "cache times", r.Cache, Times{Median: 1, P95: 1}) // rank 19 of 20
	equal(t, "upstream times", r.Upstream, Times{Median: 100, P95: 5001})
	equal(t, "limited", r.Limited, int64(16))
	equal(t, "top limited", r.TopLimited, &ClientCount{Address: "192.0.2.1", Count: 4})
	equal(t, "since answers", r.SinceAnswers, t0)
	equal(t, "since upstreams", r.SinceUpstreams, t0.Add(time.Hour))
	equal(t, "since names", r.SinceNames, time.Time{})
}

// What a DNS route's resolvers answered counts, but in none of the usual upstreams' times.
func TestRead_routesApart(t *testing.T) {
	db := openDB(t)
	insert(t, db, 0, store.StatTimeUpstream, "20", 2)
	insert(t, db, 0, store.StatTimeUpstream, store.RoutedKey(3, "2000"), 5)
	insert(t, db, 0, store.StatUpstreamQueries, "tls://a", 2)
	insert(t, db, 0, store.StatUpstreamQueries, store.RoutedKey(3, "tls://a"), 5)
	insert(t, db, 0, store.StatUpstreamTime, store.RoutedKey(3, "tls://a")+"\t2000", 5)

	r := read(t, db, t0, t0.Add(time.Hour))
	equal(t, "hours", r.Hours, []Hour{
		{Start: t0, FromUpstream: 7, UpstreamClasses: map[int64]int64{20: 2}, UpstreamClass: 20},
	})
	equal(t, "sums", []int64{r.FromUpstream, r.FromRoutes}, []int64{7, 5})
	equal(t, "times", r.Upstream, Times{Median: 20, P95: 20})
	equal(t, "upstreams", r.Upstreams, []UpstreamCount{
		{Route: 3, Address: "tls://a", Queries: 5, Median: 2000}, {Address: "tls://a", Queries: 2},
	})

	insertSlot(t, db, 0, store.SlotTimeUpstream, "20", 1)
	insertSlot(t, db, 0, store.SlotTimeUpstream, store.RoutedKey(3, "2000"), 4)
	s := readSlots(t, db, t0, t0.Add(store.Slot))[0]
	if s.FromUpstream != 7 || s.UpstreamClass != 20 || len(s.UpstreamClasses) != 1 {
		t.Errorf("slot = %+v, want 7 answers and only the usual ones' times", s)
	}
}

func TestReadUpstreamTimes(t *testing.T) {
	db := openDB(t)
	check := func(until time.Time, want Times, wantMedians ...int64) {
		t.Helper()
		times, medians, err := ReadUpstreamTimes(t.Context(), db, t0, until)
		if err != nil {
			t.Fatal(err)
		}
		equal(t, "times", times, want)
		equal(t, "medians", medians, append([]int64{}, wantMedians...))
	}
	check(t0, Times{})
	check(t0.Add(2*time.Hour), Times{}, 0, 0)
	insert(t, db, 0, store.StatTimeCache, "1", 100)
	insert(t, db, 1, store.StatTimeUpstream, "20", 2)
	insert(t, db, 1, store.StatTimeUpstream, "100", 1)
	insert(t, db, 2, store.StatTimeUpstream, "5001", 9) // outside the range
	check(t0.Add(2*time.Hour), Times{Median: 20, P95: 100}, 0, 20)
}

func TestReadTotals(t *testing.T) {
	db := openDB(t)
	insert(t, db, 1, store.StatQtype, "28", 2)
	insert(t, db, 2, store.StatQtype, "28", 2)
	insert(t, db, 2, store.StatQtype, "1", 4)
	insert(t, db, 2, store.StatQtype, "65", 9)
	insert(t, db, 0, store.StatQtype, "broken", 9)
	insert(t, db, 2, store.StatRcode, "0", 3)
	insert(t, db, 2, store.StatRcode, "3", 5)
	insert(t, db, 2, store.StatBlockedAds, "0", 1)
	insert(t, db, 2, store.StatBlockedThreats, "0", 1)
	insert(t, db, 2, store.StatBlockedThreats, "7", 6)
	insert(t, db, 2, store.StatBlockedAds, "x", 6)
	insert(t, db, 2, store.StatUpstreamQueries, "b", 5)
	insert(t, db, 3, store.StatUpstreamQueries, "b", 5)
	insert(t, db, 3, store.StatUpstreamFailed, "b", 1)
	insert(t, db, 2, store.StatUpstreamTime, "b\t10", 4)
	insert(t, db, 3, store.StatUpstreamTime, "b\t200", 5)
	insert(t, db, 3, store.StatUpstreamTime, "b", 5)
	insert(t, db, 3, store.StatUpstreamQueries, "a", 1)
	insert(t, db, 3, store.StatUpstreamFailed, "a", 1)
	insert(t, db, 3, store.StatLimited, "", 1)

	r := read(t, db, t0, t0.Add(4*time.Hour))
	equal(t, "types", r.Types, []Count{{65, 9}, {1, 4}, {28, 4}})
	equal(t, "codes", r.Codes, []Count{{3, 5}, {0, 3}})
	equal(t, "lists", r.Lists, []ListCount{{7, true, 6}, {0, false, 1}, {0, true, 1}})
	equal(t, "upstreams", r.Upstreams, []UpstreamCount{
		{Address: "a", Queries: 1, Failed: 1},
		{Address: "b", Queries: 10, Failed: 1, Median: 200},
	})
	equal(t, "top limited", r.TopLimited, (*ClientCount)(nil))
	equal(t, "since answers", r.SinceAnswers, t0.Add(time.Hour))
	equal(t, "since upstreams", r.SinceUpstreams, t0.Add(2*time.Hour))
}

func TestReadNames(t *testing.T) {
	db := openDB(t)
	insert(t, db, -1, store.StatName, "old.example", 100)
	for i := range 11 {
		insert(t, db, 1, store.StatName, fmt.Sprintf("n%02d.example", i), 2)
	}
	insert(t, db, 2, store.StatName, "n10.example", 1)
	r := read(t, db, t0, t0.Add(3*time.Hour))
	want := []NameCount{{"n10.example", 3}}
	for i := range 9 {
		want = append(want, NameCount{fmt.Sprintf("n%02d.example", i), 2})
	}
	equal(t, "names", r.Names, want)
	equal(t, "since names", r.SinceNames, t0.Add(time.Hour))
	equal(t, "since answers", r.SinceAnswers, time.Time{})
}

func TestReadNames_hidden(t *testing.T) {
	db := openDB(t)
	insert(t, db, 1, store.StatName, "noise.example", 100)
	insert(t, db, 1, store.StatName, "a.b.noise.example", 90)
	insert(t, db, 1, store.StatName, "notnoise.example", 80)
	for i := range 12 {
		insert(t, db, 1, store.StatName, fmt.Sprintf("n%02d.example", i), int64(50-i))
	}
	want := []NameCount{{"notnoise.example", 80}}
	for i := range 10 {
		if i != 3 {
			want = append(want, NameCount{fmt.Sprintf("n%02d.example", i), int64(50 - i)})
		}
	}
	until := t0.Add(3 * time.Hour)
	equal(t, "names", read(t, db, t0, until, "n03.example", "noise.example").Names, want)
	r := read(t, db, t0, until, "example")
	equal(t, "names with all of them hidden", r.Names, []NameCount(nil))
	equal(t, "since names with all of them hidden", r.SinceNames, t0.Add(time.Hour))
}

// None walks the rows of other kinds, of which the names are by far the most.
func TestRead_usesTheKey(t *testing.T) {
	db := openDB(t)
	for _, query := range []string{hoursQuery, totalsQuery, namesQuery, sinceNamesQuery} {
		rows, err := db.QueryContext(t.Context(), `EXPLAIN QUERY PLAN `+query, []any{0, 1, 1}[:strings.Count(query, "?")]...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(plan, "\n"), "PRIMARY KEY (kind=? AND hour>? AND hour<?)") {
			t.Errorf("%s\nplan: %q", query, plan)
		}
	}
}

func TestPercentile(t *testing.T) {
	for _, tc := range []struct {
		c           classes
		median, p95 int64
	}{
		{nil, 0, 0},
		{classes{5: 1}, 5, 5},
		{classes{5: 1, 10: 1}, 5, 10},
		{classes{1: 95, 5001: 5}, 1, 1},
		{classes{1: 94, 5001: 6}, 1, 5001},
	} {
		equal(t, fmt.Sprintf("median of %v", tc.c), tc.c.percentile(50), tc.median)
		equal(t, fmt.Sprintf("p95 of %v", tc.c), tc.c.percentile(95), tc.p95)
	}
}

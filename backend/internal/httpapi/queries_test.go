package httpapi

import (
	"database/sql"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

// plan is how SQLite would run a statement, one step per line.
func (f *fixture) plan(stmt string, args ...any) string {
	f.t.Helper()
	steps, err := selectAll(f.t.Context(), f.st.DB, func(rows *sql.Rows) (string, error) {
		var (
			id, parent, unused int
			detail             string
		)
		err := rows.Scan(&id, &parent, &unused, &detail)
		return detail, err
	}, "EXPLAIN QUERY PLAN "+stmt, args...)
	f.ok(err)
	return strings.Join(steps, "\n")
}

// The log is the one large table: a page of it must neither walk it nor sort it.
func TestQueryLog_plans(t *testing.T) {
	f := newFixture(t)
	check := func(name, plan, search string, mayGroup bool) {
		t.Helper()
		t.Logf("%s:\n%s", name, plan)
		if !strings.Contains(plan, search) {
			t.Errorf("%s: no %q in\n%s", name, search, plan)
		}
		for _, step := range strings.Split(plan, "\n") {
			if step == "SCAN q" || strings.HasPrefix(step, "SCAN q ") || strings.HasPrefix(step, "SCAN query") ||
				!mayGroup && strings.Contains(step, "TEMP B-TREE") {
				t.Errorf("%s: %s", name, step)
			}
		}
	}
	const (
		byResult = "SEARCH q USING INDEX query_blocked (result=?"
		byDevice = "SEARCH q USING INDEX query_device (device_id=?"
	)
	for _, tt := range []struct{ params, search string }{
		{"result=threat_blocked", byResult + ")"},
		{"result=ad_blocked", byResult + ")"},
		{"result=ad_blocked&before=9", byResult + " AND id<?)"},
		{"device=1", byDevice + ")"},
		{"device=1&before=9", byDevice + " AND id<?)"},
		{"device=1&result=allowed", byDevice + ")"},
		{"device=1&result=ad_blocked", "SEARCH q USING INDEX "}, // either index will do
		{"device=1&result=threat_blocked", byResult + ")"},
	} {
		params, err := url.ParseQuery(tt.params)
		f.ok(err)
		where, args, err := queryFilter(params)
		f.ok(err)
		check(tt.params, f.plan(queriesStatement(where), append(args, queriesPerPage+1)...), tt.search, false)
	}
	check("lookups", f.plan(lookupsStatement, 1, "bad.example", maxLookups), byDevice+")", false)
	const window = "SEARCH query USING INDEX query_ts (ts>?)"
	check("top devices", f.plan(topDevicesStatement, store.ResultAllowed, at(time.Hour), overviewTop), window, true)
	check("top blocked", f.plan(topBlockedStatement, at(time.Hour), store.ResultAllowed, overviewTop), window, true)
}

func TestQueries_filtersAndCursor(t *testing.T) {
	f := signedIn(t)
	f.household()
	// The times run against the ids: the order is that of writing.
	for i, q := range []struct {
		device any
		result string
	}{
		{1, "allowed"}, {1, "ad_blocked"}, {2, "threat_blocked"}, {2, "ad_blocked"},
		{nil, "ad_blocked"}, {1, "threat_blocked"}, {2, "allowed"}, {1, "ad_blocked"},
	} {
		f.query(time.Duration(i+1)*time.Minute, q.device, "x.example", q.result, "", nil)
	}
	for params, want := range map[string][]int64{
		"":                                    {8, 7, 6, 5, 4, 3, 2, 1},
		"before=4":                            {3, 2, 1},
		"result=allowed":                      {7, 1},
		"result=ad_blocked":                   {8, 5, 4, 2},
		"result=ad_blocked&before=5":          {4, 2},
		"result=threat_blocked":               {6, 3},
		"device=1":                            {8, 6, 2, 1},
		"device=1&before=6":                   {2, 1},
		"device=2":                            {7, 4, 3},
		"device=1&result=ad_blocked":          {8, 2},
		"device=2&result=threat_blocked":      {3},
		"device=1&result=allowed":             {1},
		"device=1&result=ad_blocked&before=8": {2},
	} {
		var got []int64
		for _, q := range get[queriesBody](f, "queries?"+params).Queries {
			got = append(got, q.ID)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", params, got, want)
		}
	}
}

package httpapi

import (
	"database/sql"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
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
		{"result=blocked", byResult + ")"},
		{"result=blocked&before=9", byResult + " AND id<?)"},
		{"device=1", byDevice + ")"},
		{"device=1&before=9", byDevice + " AND id<?)"},
		{"device=1&result=allowed", byDevice + ")"},
		{"device=1&result=blocked", "SEARCH q USING INDEX "}, // either index will do
		{"device=1&result=threat_blocked", byResult + ")"},
	} {
		params, err := url.ParseQuery(tt.params)
		f.ok(err)
		where, args, err := queryFilter(params)
		f.ok(err)
		check(tt.params, f.plan(queriesStatement(where), append(args, queriesPerPage+1)...), tt.search, false)
	}
	lookups := f.plan(lookupsStatement, 1, "bad.example", maxLookups, true)
	for _, search := range []string{
		"SEARCH query USING COVERING INDEX query_name (device_id=? AND name=?)",
		"SEARCH query USING COVERING INDEX query_rule (device_id=? AND rule=?)",
		"SEARCH query USING COVERING INDEX query_name (device_id=?)", // the names below
		"SEARCH q USING INTEGER PRIMARY KEY (rowid=?)",
	} {
		check("lookups", lookups, search, true) // sorts ids, not rows
	}
	if strings.Contains(lookups, "query_device") {
		t.Error("lookups: walks the device's queries")
	}
	check("top devices", f.plan(topDevicesStatement, at(time.Hour), at(0), overviewTop),
		"SEARCH device_hour USING PRIMARY KEY (hour>? AND hour<?)", true)
	check("top blocked", f.plan(topBlockedStatement, at(time.Hour), at(0), overviewTop),
		"SEARCH blocked_hour USING PRIMARY KEY (hour>? AND hour<?)", true)
	oldest := f.plan(oldestTopStatement, at(time.Hour), at(0))
	check("oldest top, devices", oldest, "SEARCH device_hour USING PRIMARY KEY (hour>? AND hour<?)", false)
	check("oldest top, blocked", oldest, "SEARCH blocked_hour USING PRIMARY KEY (hour>? AND hour<?)", false)
}

func TestQueries_filtersAndCursor(t *testing.T) {
	f := signedIn(t)
	f.household()
	// The times run against the ids: the order is that of writing.
	for i, q := range []struct {
		device any
		result string
	}{
		{1, "allowed"}, {1, "blocked"}, {2, "threat_blocked"}, {2, "blocked"},
		{nil, "blocked"}, {1, "threat_blocked"}, {2, "allowed"}, {1, "blocked"},
	} {
		f.query(time.Duration(i+1)*time.Minute, q.device, "x.example", q.result, "", nil)
	}
	for params, want := range map[string][]int64{
		"":                                 {8, 7, 6, 5, 4, 3, 2, 1},
		"before=4":                         {3, 2, 1},
		"result=allowed":                   {7, 1},
		"result=blocked":                   {8, 5, 4, 2},
		"result=blocked&before=5":          {4, 2},
		"result=threat_blocked":            {6, 3},
		"device=1":                         {8, 6, 2, 1},
		"device=1&before=6":                {2, 1},
		"device=2":                         {7, 4, 3},
		"device=1&result=blocked":          {8, 2},
		"device=2&result=threat_blocked":   {3},
		"device=1&result=allowed":          {1},
		"device=1&result=blocked&before=8": {2},
	} {
		var got []int64
		for _, q := range get[queriesBody](f, "queries?"+params).Queries {
			got = append(got, q.ID)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", params, got, want)
		}
	}
	const want = "result is allowed, blocked or threat_blocked"
	if got := f.call("GET", "queries?result=ad_blocked", "", 400).Body.String(); !strings.Contains(got, want) {
		t.Errorf("error = %s, want %q in it", got, want)
	}
}

// What a rule from the log needs: the policy the device is in today, and the domain the name belongs to.
func TestQueries_policyAndDomain(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.call("POST", "policies", `{"name":"Kids"}`, 201)
	for _, q := range []struct { // ids 1 to 5
		device any
		name   string
	}{
		{1, "www.shop.co.uk"}, {2, "shop.co.uk"}, {nil, "a.b.example.com"}, {1, "printer"}, {1, "co.uk"},
	} {
		f.query(time.Minute, q.device, q.name, "allowed", "", nil)
	}
	f.call("PUT", "devices/1/policy", `{"policy":2}`, 204) // after the queries: the entry has today's

	type entry struct {
		policy int64
		domain string
	}
	want := func(want ...entry) {
		t.Helper()
		var got []entry
		for _, q := range get[queriesBody](f, "queries").Queries {
			got = append(got, entry{q.Policy, q.Domain})
		}
		slices.Reverse(got)
		if !slices.Equal(got, want) {
			t.Errorf("queries = %v, want %v", got, want)
		}
	}
	want(entry{2, "shop.co.uk"}, entry{1, ""}, entry{1, "example.com"}, entry{2, ""}, entry{2, ""})
	if raw := f.call("GET", "queries?q=printer", "", 200).Body.String(); strings.Contains(raw, `"domain"`) ||
		!strings.Contains(raw, `"policy":2`) {
		t.Errorf("body = %s", raw)
	}
	f.call("DELETE", "devices/1", "", 204)
	want(entry{1, "shop.co.uk"}, entry{1, ""}, entry{1, "example.com"}, entry{1, ""}, entry{1, ""})
}

// A removed list leaves no name; without the mark its block would read as an own rule's.
func TestQueries_listRemoved(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.query(time.Minute, 1, "own.example", "blocked", "own.example", nil)
	f.query(time.Minute, 1, "listed.example", "blocked", "listed.example", 1)
	want := func(want ...bool) {
		t.Helper()
		var got []bool
		for _, q := range get[queriesBody](f, "queries").Queries {
			got = append(got, q.ListRemoved)
		}
		slices.Reverse(got)
		if !slices.Equal(got, want) {
			t.Errorf("listRemoved = %v, want %v", got, want)
		}
	}
	want(false, false)
	f.exec(`DELETE FROM list`)
	want(false, true)
}

func queryIDs(b queriesBody) []int64 {
	var ids []int64
	for _, q := range b.Queries {
		ids = append(ids, q.ID)
	}
	return ids
}

func ago(d time.Duration) string { return t0.Add(-d).Format(time.RFC3339) }

func TestQueries_window(t *testing.T) {
	f := signedIn(t)
	f.household()
	for _, age := range []time.Duration{5, 4, 3, 2, 1} { // ids 1 to 5
		f.query(age*time.Minute, 1, "x.example", "allowed", "", nil)
	}
	f.exec(`UPDATE query SET ts = ts - 1 WHERE id = 2`) // 1 ms before the minute

	zoned := t0.Add(-3 * time.Minute).In(time.FixedZone("", 2*60*60)).Format(time.RFC3339)
	for _, c := range []struct {
		since, until string
		want         []int64
	}{
		{"", "", []int64{5, 4, 3, 2, 1}},
		{ago(4 * time.Minute), "", []int64{5, 4, 3}},
		{ago(3 * time.Minute), "", []int64{5, 4, 3}},
		{zoned, "", []int64{5, 4, 3}},
		{"", ago(3 * time.Minute), []int64{2, 1}},
		{ago(5 * time.Minute), ago(2 * time.Minute), []int64{3, 2, 1}},
		{ago(2 * time.Minute), ago(2 * time.Minute), nil},
	} {
		params := url.Values{"since": {c.since}, "until": {c.until}}
		if got := queryIDs(get[queriesBody](f, "queries?"+params.Encode())); !slices.Equal(got, c.want) {
			t.Errorf("since %q until %q = %v, want %v", c.since, c.until, got, c.want)
		}
	}
}

func TestQueries_client(t *testing.T) {
	f := signedIn(t)
	f.household()
	for range 4 {
		f.query(time.Minute, 1, "x.example", "allowed", "", nil)
	}
	// By address, whatever device the row has.
	f.exec(`UPDATE query SET client_ip = '192.168.1.20' WHERE id = 2`)
	f.exec(`UPDATE query SET client_ip = '2001:db8::10', device_id = NULL WHERE id = 3`)

	for client, want := range map[string][]int64{
		"192.168.1.10": {4, 1}, "192.168.1.20": {2}, "192.168.1.1": nil, "::ffff:192.168.1.20": {2},
		"2001:DB8:0::10": {3},
	} {
		if got := queryIDs(get[queriesBody](f, "queries?client="+client)); !slices.Equal(got, want) {
			t.Errorf("client %s = %v, want %v", client, got, want)
		}
	}
}

func TestQueries_exactNameInQuotes(t *testing.T) {
	f := signedIn(t)
	f.household()
	for _, name := range []string{"t.co", "microsoft.com", "a_b.example", "axb.example"} { // ids 1 to 4
		f.query(time.Minute, 1, name, "allowed", "", nil)
	}
	for q, want := range map[string][]int64{
		`t.co`: {2, 1}, `"t.co"`: {1}, ` "T.CO" `: {1}, `"a_b.example"`: {3}, `"t.c"`: nil,
		// Still being typed.
		`"`: nil, `"t.co`: nil,
	} {
		if got := queryIDs(get[queriesBody](f, "queries?q="+url.QueryEscape(q))); !slices.Equal(got, want) {
			t.Errorf("q %s = %v, want %v", q, got, want)
		}
	}
}

func TestQueries_limitPagesThroughAWindow(t *testing.T) {
	f := signedIn(t)
	f.household()
	// Rows outside the window lie between those inside: written order is not time order.
	for _, age := range []time.Duration{10, 5, 30, 6, 1, 7, 5, 30, 8, 1} { // ids 1 to 10, window 2, 4, 6, 7, 9
		f.query(age*time.Minute, 1, "x.example", "allowed", "", nil)
	}
	page := func(since time.Duration, before string) queriesBody {
		return get[queriesBody](f, "queries?"+url.Values{
			"since": {ago(since)}, "until": {ago(2 * time.Minute)}, "limit": {"2"}, "before": {before},
		}.Encode())
	}
	for _, c := range []struct {
		since time.Duration
		pages [][]int64
	}{
		{9 * time.Minute, [][]int64{{9, 7}, {6, 4}, {2}}},
		{7 * time.Minute, [][]int64{{7, 6}, {4, 2}}}, // the last one just full
	} {
		before := ""
		for i, want := range c.pages {
			b := page(c.since, before)
			if got := queryIDs(b); !slices.Equal(got, want) {
				t.Fatalf("since %v page %d = %v, want %v", c.since, i, got, want)
			}
			if last := i == len(c.pages)-1; last != (b.Next == nil) {
				t.Fatalf("since %v page %d of %d: next %v", c.since, i, len(c.pages), b.Next)
			}
			if b.Next != nil {
				before = *b.Next
			}
		}
	}
}

func TestQueries_limit(t *testing.T) {
	f := signedIn(t)
	f.household()
	for range queriesPerPage + 1 {
		f.query(time.Minute, 1, "x.example", "allowed", "", nil)
	}
	if b := get[queriesBody](f, "queries"); len(b.Queries) != queriesPerPage || b.Next == nil {
		t.Errorf("no limit: %d queries, next %v", len(b.Queries), b.Next)
	}
	if b := get[queriesBody](f, "queries?limit=1000"); len(b.Queries) != queriesPerPage+1 || b.Next != nil {
		t.Errorf("limit 1000: %d queries, next %v", len(b.Queries), b.Next)
	}
}

func TestQueries_badParams(t *testing.T) {
	f := signedIn(t)
	for _, p := range []string{
		"limit=0", "limit=-1", "limit=1001", "limit=x", "since=x", "until=x", "client=x",
		"client=fe80::1%eth0&limit=5", "client=192.168.1.5;limit=5",
	} {
		f.call("GET", "queries?"+p, "", http.StatusBadRequest)
	}
}

func TestQueries_encodedZone(t *testing.T) {
	f := signedIn(t)
	f.household()
	for range 2 {
		f.query(time.Minute, 1, "x.example", "allowed", "", nil)
	}
	f.exec(`UPDATE query SET client_ip = 'fe80::1' WHERE id = 2`)
	if got := queryIDs(get[queriesBody](f, "queries?client=fe80::1%25eth0&limit=5")); !slices.Equal(got, []int64{2}) {
		t.Errorf("queries = %v, want 2 alone", got)
	}
}

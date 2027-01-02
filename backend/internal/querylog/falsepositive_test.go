package querylog

import (
	"context"
	"database/sql"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/event"
)

const allowedSlots = `SELECT coalesce(sum(count), 0) FROM stat_slot WHERE kind = ?`

// falsePositives has two devices, the second in a policy of its own, and what lists and others refused them.
func falsePositives(t *testing.T) *sql.DB {
	t.Helper()
	db := openDB(t)
	exec(t, db, `INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
	exec(t, db, `INSERT INTO device (id, policy_id, first_seen, last_seen) VALUES (2, 2, 1, 1)`)
	second := netip.MustParseAddr("192.0.2.2")
	l := newLog(db, func(o *Options) {
		o.Device = func(_ context.Context, ip netip.Addr, _ time.Time) (int64, error) {
			if ip == second {
				return 2, nil
			}
			return 1, nil
		}
	})
	record := func(from netip.Addr, after time.Duration, r event.Result, name, rule string, list int64, change func(*event.Event)) {
		e := event.Event{Time: t0.Add(after), Client: from, Name: name, Qtype: 1, Result: r, Rule: rule, ListID: list}
		if change != nil {
			change(&e)
		}
		l.Record(e)
	}
	stop := start(t, l)
	record(client, 0, event.ThreatBlocked, "chat.good.example", "good.example", 7, nil)
	record(client, time.Minute, event.ThreatBlocked, "chat.good.example", "good.example", 7, nil)
	record(client, 2*time.Hour, event.ThreatBlocked, "chat.good.example", "good.example", 7, nil)
	record(second, 0, event.ThreatBlocked, "chat.good.example", "good.example", 7, nil)
	record(client, 0, event.Blocked, "good.example", "good.example", 8, nil)
	// An alias that leads there, answered from the cache.
	record(client, 0, event.Blocked, "www.shop.example", "good.example", 8, func(e *event.Event) { e.Cached = true })
	record(client, 0, event.ThreatBlocked, "notgood.example", "notgood.example", 7, nil)
	record(client, 0, event.Blocked, "good.example", "good.example", 0, nil) // the owner's own
	record(client, 0, event.Blocked, "good.example", "", 0, func(e *event.Event) { e.Frozen = true })
	record(client, 0, event.Allowed, "good.example", "", 0, nil)
	stop()
	return db
}

func correct(t *testing.T, db *sql.DB, domain string) {
	t.Helper()
	if err := FalsePositive(t.Context(), db, domain, t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestFalsePositive(t *testing.T) {
	db := falsePositives(t)
	sum := `SELECT coalesce(sum(count), 0) FROM query_hour WHERE result = ?`
	correct(t, db, "good.example") // no rule allows it
	want(t, db, 5, sum, "threat_blocked")

	exec(t, db, `INSERT INTO rule (domain, action) VALUES ('good.example', 'allow')`)
	for range 2 { // the second time there is nothing left to move
		correct(t, db, "good.example")
		want(t, db, 1, sum, "threat_blocked")
		want(t, db, 2, sum, "blocked") // what no list refused
		want(t, db, 7, sum, "allowed")
		want(t, db, 1, sum+` AND cached = 1`, "allowed")
		want(t, db, 1, allowedSlots, "threat_blocked")
		want(t, db, 2, allowedSlots, "blocked")
		want(t, db, 7, allowedSlots, "allowed")
		want(t, db, 1, allowedSlots, "allowed_cached")
		want(t, db, 1, `SELECT sum(count) FROM stat_hour WHERE kind = 'blocked_threats'`)
		want(t, db, 0, `SELECT count(*) FROM stat_hour WHERE kind = 'blocked' AND key = '8'`)
		want(t, db, 2, `SELECT sum(count) FROM stat_hour WHERE kind = 'blocked'`)
		want(t, db, 0, `SELECT count(*) FROM blocked_hour WHERE name IN ('chat.good.example', 'www.shop.example')`)
		want(t, db, 1, `SELECT count FROM blocked_hour WHERE name = 'notgood.example'`)
		want(t, db, 2, `SELECT count FROM blocked_hour WHERE name = 'good.example'`)
		want(t, db, 3, `SELECT sum(blocked) FROM device_hour`)
		want(t, db, 10, `SELECT sum(queries) FROM device_hour`)
		want(t, db, 3, `SELECT blocked FROM device WHERE id = 1`)
		want(t, db, 0, `SELECT blocked FROM device WHERE id = 2`)
	}
	// The log says what happened.
	want(t, db, 5, `SELECT count(*) FROM query WHERE result = 'threat_blocked'`)
	want(t, db, 6, `SELECT count(*) FROM query WHERE false_positive = 1`)
}

func TestFalsePositive_ofOnePolicy(t *testing.T) {
	db := falsePositives(t)
	exec(t, db, `INSERT INTO rule (policy_id, domain, action) VALUES (2, 'chat.good.example', 'allow')`)
	correct(t, db, "chat.good.example")
	want(t, db, 0, `SELECT blocked FROM device WHERE id = 2`)
	want(t, db, 8, `SELECT blocked FROM device WHERE id = 1`)
	want(t, db, 3, `SELECT sum(count) FROM blocked_hour WHERE name = 'chat.good.example'`)
	// Then for the others too: each query is moved once.
	exec(t, db, `INSERT INTO rule (domain, action) VALUES ('chat.good.example', 'allow')`)
	correct(t, db, "chat.good.example")
	want(t, db, 5, `SELECT blocked FROM device WHERE id = 1`)
	want(t, db, 0, `SELECT count(*) FROM blocked_hour WHERE name = 'chat.good.example'`)
}

// The allow is for the name that led to what a list has.
func TestFalsePositive_alias(t *testing.T) {
	db := falsePositives(t)
	exec(t, db, `INSERT INTO rule (domain, action) VALUES ('shop.example', 'allow')`)
	correct(t, db, "shop.example")
	want(t, db, 1, `SELECT count(*) FROM query WHERE false_positive = 1 AND name = 'www.shop.example'`)
	want(t, db, 1, `SELECT count(*) FROM query WHERE false_positive = 1`)
}

func TestFalsePositive_oldCountersStayAway(t *testing.T) {
	db := falsePositives(t)
	exec(t, db, `DELETE FROM stat_slot`)
	exec(t, db, `INSERT INTO rule (domain, action) VALUES ('good.example', 'allow')`)
	correct(t, db, "good.example")
	want(t, db, 0, `SELECT count(*) FROM stat_slot`)
}

// The filter goes by the policy's own block there.
func TestFalsePositive_againstThePolicysBlock(t *testing.T) {
	db := falsePositives(t)
	exec(t, db, `INSERT INTO rule (policy_id, domain, action) VALUES (NULL, 'chat.good.example', 'allow'),
		(2, 'chat.good.example', 'block')`)
	correct(t, db, "chat.good.example")
	want(t, db, 1, `SELECT blocked FROM device WHERE id = 2`)
	want(t, db, 1, `SELECT sum(count) FROM blocked_hour WHERE name = 'chat.good.example'`)
}

// The allowed domain is above what the list has and the alias led to.
func TestFalsePositive_aliasBelow(t *testing.T) {
	db := falsePositives(t)
	exec(t, db, `UPDATE query SET rule = 'a.vendor.example' WHERE name = 'www.shop.example'`)
	exec(t, db, `INSERT INTO rule (domain, action) VALUES ('vendor.example', 'allow')`)
	correct(t, db, "vendor.example")
	want(t, db, 1, `SELECT count(*) FROM query WHERE false_positive = 1`)
	want(t, db, 0, `SELECT count(*) FROM blocked_hour WHERE name = 'www.shop.example'`)
}

// By the hour once the slots are of no use any more.
func TestFalsePositive_old(t *testing.T) {
	db := falsePositives(t)
	exec(t, db, `INSERT INTO rule (domain, action) VALUES ('good.example', 'allow')`)
	if err := FalsePositive(t.Context(), db, "good.example", t0.Add(10*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	want(t, db, 7, `SELECT sum(count) FROM query_hour WHERE result = 'allowed'`)
	want(t, db, 0, `SELECT count(*) FROM blocked_hour WHERE name = 'chat.good.example'`)
	want(t, db, 1, allowedSlots, "allowed") // left alone
}

func TestSync(t *testing.T) {
	db := openDB(t)
	l := newLog(db, nil)
	stop := start(t, l)
	defer stop()
	l.Record(event.Event{Time: t0, Client: client, Name: "a.example", Qtype: 1, Result: event.Allowed})
	if err := l.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	want(t, db, 1, `SELECT count(*) FROM query`)
}

func TestFalsePositive_usesTheIndexes(t *testing.T) {
	db := openDB(t)
	rows, err := db.QueryContext(t.Context(), `EXPLAIN QUERY PLAN `+blockedGroupsQuery, "good.example")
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
	all := strings.Join(plan, "\n")
	for _, step := range []string{"query_name (device_id=? AND name=?)", "query_rule (device_id=? AND rule=?)"} {
		if !strings.Contains(all, step) {
			t.Errorf("no %q in the plan:\n%s", step, all)
		}
	}
}

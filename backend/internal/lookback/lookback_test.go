package lookback

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"
	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/incident"
	"github.com/trick77/homeguard/internal/store"
)

const threatList = 3

var t0 = time.UnixMilli(1_800_000_000_000)

// fixture is a running Runner on a real database, filter and tracker.
type fixture struct {
	t       *testing.T
	st      *store.Store
	filter  *filter.Filter
	tracker *incident.Tracker
	runner  *Runner
	done    chan struct{} // one per finished run
	log     bytes.Buffer  // read it only between runs
}

// newFixture starts the runner, after change had its way with it.
func newFixture(t *testing.T, change func(*fixture)) *fixture {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{t: t, st: st, done: make(chan struct{}, 100)}
	f.filter = filter.New(filter.Options{
		Dir: t.TempDir(), Refresh: time.Hour, Client: http.DefaultClient, Log: slog.New(slog.DiscardHandler),
	})
	f.tracker, err = incident.New(incident.Options{
		DB: st.DB, Log: slog.New(slog.DiscardHandler), Key: bytes.Repeat([]byte{7}, 32),
		Device: func(context.Context, netip.Addr, time.Time) (int64, error) { return 1, nil },
		Send:   func(context.Context, string, notify.Message) error { return nil },
		Now:    func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.runner = New(Options{
		DB: st.DB, Match: f.filter.Match, Open: f.tracker.OpenEarlier,
		Log: slog.New(slog.NewTextHandler(&f.log, nil)), Done: func() { f.done <- struct{}{} },
	})
	f.exec(`INSERT INTO policy (id, name) VALUES (2, 'Kids')`)
	f.exec(`INSERT INTO device (id, name, policy_id, first_seen, last_seen) VALUES (1, 'laptop', NULL, 1, 1),
		(2, 'tablet', 2, 1, 1)`)
	if change != nil {
		change(f)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { defer close(ended); f.runner.Run(ctx) }()
	t.Cleanup(func() { cancel(); waittest.Done(t, "Run ends", ended) })
	return f
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.st.DB.ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
}

// profile has the device know domain, last asked for days ago.
func (f *fixture) profile(device int64, domain string, days int) {
	f.t.Helper()
	f.exec(`INSERT INTO device_domain (device_id, domain, first_seen, last_seen) VALUES (?, ?, 1, ?)`,
		device, domain, t0.AddDate(0, 0, -days).UnixMilli())
}

func (f *fixture) query(device any, name, result, note string, days int) {
	f.t.Helper()
	f.exec(`INSERT INTO query (ts, device_id, client_ip, name, qtype, result, cached, rcode, duration_ms, note)
		VALUES (?, ?, '', ?, 1, ?, 0, 0, 1, ?)`, t0.AddDate(0, 0, -days).UnixMilli(), device, name, result, note)
}

// lists replaces the content of the threat list, and that of a nuisance list.
func (f *fixture) lists(threats, ads string) {
	f.filter.SetLists([]filter.ListSpec{
		{ID: threatList, Pasted: true, Content: threats, Class: filter.Threat},
		{ID: 4, Pasted: true, Content: ads, Class: filter.Nuisance},
	})
}

// look is one whole run.
func (f *fixture) look() {
	f.t.Helper()
	f.runner.Wake()
	waittest.Recv(f.t, "the run to finish", f.done)
}

// want wants exactly these incidents, each "device indicator, days since it was asked for".
func (f *fixture) want(want ...string) {
	f.t.Helper()
	rows, err := f.st.DB.QueryContext(f.t.Context(), `SELECT device_id, indicator, asked_at FROM incident
		WHERE origin = 'lookback' AND list_id = ? ORDER BY device_id, indicator`, threatList)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var device, at int64
		var indicator string
		if err := rows.Scan(&device, &indicator, &at); err != nil {
			f.t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%d %s, %d", device, indicator, int(t0.Sub(time.UnixMilli(at)).Hours())/24))
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		f.t.Errorf("incidents = %q, want %q", got, want)
	}
}

func TestLook_profile(t *testing.T) {
	f := newFixture(t, nil)
	f.profile(1, "bad.example", 40)
	f.profile(1, "good.example", 1)
	f.profile(2, "bad.example", 3)
	f.profile(2, "ads.example", 3)
	f.look()
	f.want()
	f.lists("||bad.example^", "||ads.example^")
	f.look()
	f.want("1 bad.example, 40", "2 bad.example, 3")
	if !strings.Contains(f.log.String(), "candidates=4 finds=2 opened=2 duration=") {
		t.Errorf("log = %s", f.log.String())
	}
}

func TestLook_queryLog(t *testing.T) {
	f := newFixture(t, nil)
	f.lists("0.0.0.0 cdn.bad.example\n0.0.0.0 paused.example\n0.0.0.0 blocked.example\n0.0.0.0 rewritten.example\n"+
		"0.0.0.0 nobody.example", "")
	f.query(1, "cdn.bad.example", "allowed", "", 9)
	f.query(1, "cdn.bad.example", "allowed", "", 4)
	f.query(1, "cdn.bad.example", "threat_blocked", "", 2) // not when it was resolved
	f.query(1, "www.bad.example", "allowed", "", 1)
	f.query(1, "paused.example", "allowed", "paused", 5)
	f.query(1, "blocked.example", "threat_blocked", "", 1)
	f.query(1, "rewritten.example", "allowed", "rewritten", 1)
	f.query(nil, "nobody.example", "allowed", "", 1)
	f.profile(1, "bad.example", 1) // an exact entry says nothing about it
	f.look()
	f.want("1 cdn.bad.example, 4", "1 paused.example, 5")
}

func TestLook_latestOfBothSources(t *testing.T) {
	f := newFixture(t, nil)
	f.lists("||bad.example^\n||worse.example^", "")
	f.profile(1, "bad.example", 6)
	f.query(1, "www.bad.example", "allowed", "", 2)
	f.profile(1, "worse.example", 1)
	f.query(1, "www.worse.example", "allowed", "", 3)
	f.look()
	f.want("1 bad.example, 2", "1 worse.example, 1")
}

func TestLook_allowedByTheOwner(t *testing.T) {
	f := newFixture(t, nil)
	f.lists("||bad.example^\n||worse.example^", "")
	policies := []filter.PolicySpec{{ID: 1}, {ID: 2, Allow: []string{"worse.example"}}}
	f.filter.SetPolicies([]string{"bad.example"}, nil, policies)
	for _, device := range []int64{1, 2} {
		f.profile(device, "bad.example", 1)
		f.query(device, "www.worse.example", "allowed", "", 1)
	}
	f.look()
	f.want("1 worse.example, 1") // the other device's policy allows it
	f.filter.SetPolicies(nil, nil, policies)
	f.look()
	f.want("1 bad.example, 1", "1 worse.example, 1", "2 bad.example, 1")
}

func TestLook_againOpensNothing(t *testing.T) {
	f := newFixture(t, nil)
	f.lists("||bad.example^\n||worse.example^", "")
	f.profile(1, "bad.example", 1)
	f.profile(1, "worse.example", 1)
	f.look()
	f.want("1 bad.example, 1", "1 worse.example, 1")
	if err := f.tracker.Resolve(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	f.look()
	f.want("1 bad.example, 1", "1 worse.example, 1")
	if !strings.Contains(f.log.String(), "finds=2 opened=0") {
		t.Errorf("log = %s", f.log.String())
	}
}

func TestLook_pages(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.runner.page = 2 })
	var want []string
	for i := range 5 {
		f.profile(1, fmt.Sprintf("p%d.other", i), 1)
		f.query(1, fmt.Sprintf("q%d.other", i), "allowed", "", 1)
	}
	f.lists("p0.other\np3.other\np4.other\nq1.other\nq2.other\nq4.other", "")
	for _, name := range []string{"p0", "p3", "p4", "q1", "q2", "q4"} {
		want = append(want, "1 "+name+".other, 1")
	}
	f.look()
	f.want(want...)
	if !strings.Contains(f.log.String(), "candidates=10 finds=6 opened=6") {
		t.Errorf("log = %s", f.log.String())
	}
}

func TestWake_duringARun(t *testing.T) {
	opening, goOn := make(chan struct{}), make(chan struct{})
	f := newFixture(t, func(f *fixture) {
		f.runner.opt.Open = func(context.Context, int64, []incident.Earlier) (int, error) {
			opening <- struct{}{}
			<-goOn
			return 0, nil
		}
	})
	f.lists("||bad.example^", "")
	f.profile(1, "bad.example", 1)
	f.runner.Wake()
	waittest.Recv(t, "the first run", opening)
	for range 3 {
		f.runner.Wake()
	}
	goOn <- struct{}{}
	waittest.Recv(t, "the first run to finish", f.done)
	waittest.Recv(t, "the second run", opening)
	// Only a run takes a wake: with none left when the second is on its way, no third follows.
	if n := len(f.runner.wake); n != 0 {
		t.Errorf("%d more runs are waiting", n)
	}
	goOn <- struct{}{}
	waittest.Recv(t, "the second run to finish", f.done)
}

func TestRun_goesOnAfterAnError(t *testing.T) {
	broken := true
	f := newFixture(t, func(f *fixture) {
		open := f.runner.opt.Open
		f.runner.opt.Open = func(ctx context.Context, id int64, finds []incident.Earlier) (int, error) {
			if broken {
				return 0, errors.New("disk full")
			}
			return open(ctx, id, finds)
		}
	})
	f.lists("||bad.example^", "")
	f.profile(1, "bad.example", 1)
	f.look()
	f.want()
	if !strings.Contains(f.log.String(), "disk full") {
		t.Errorf("log = %s", f.log.String())
	}
	broken = false
	f.look()
	f.want("1 bad.example, 1")
}

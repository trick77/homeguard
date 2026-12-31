package filter

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/ship/kit/waittest"
)

const sample = `# comment
! comment
[format]
0.0.0.0 hosts.example www.hosts.example # why
127.0.0.1 localhost
0.0.0.0 0.0.0.0
192.0.2.7 rewrite.example
Plain.Example
*.wild.example
||tree.example^
||important.example^$important
@@||ok.tree.example^
||third.example^$third-party
/regex[0-9]+/
page.example##.banner
nodot
||*.below.example^
0.0.0.0 tab.example	# breaks login on shop.example
plaintab.example	# note
`

func parse(t *testing.T, s string) *Set {
	t.Helper()
	set, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestParse(t *testing.T) {
	s := parse(t, sample)
	for name, blocked := range map[string]bool{
		"hosts.example": true, "www.hosts.example": true, "sub.hosts.example": false,
		"plain.example": true, "sub.plain.example": false,
		"wild.example": true, "a.b.wild.example": true,
		"tree.example": true, "a.tree.example": true, "nottree.example": false,
		"below.example": false, "x.below.example": true, "a.x.below.example": true,
		"tab.example": true, "shop.example": false, "plaintab.example": true,
		"rewrite.example": false, "third.example": false, "page.example": false,
		"localhost": false, "0.0.0.0": false, "example": false,
	} {
		if got := s.block.match(name) != ""; got != blocked {
			t.Errorf("%s blocked = %v, want %v", name, got, blocked)
		}
	}
	if s.importantBlock.match("x.important.example") != "important.example" {
		t.Error("the important rule is missing")
	}
	if s.allow.match("x.ok.tree.example") != "ok.tree.example" {
		t.Error("the exception is missing")
	}
	if s.Rules() != 10 || s.Skipped() != 5 {
		t.Errorf("rules, skipped = %d, %d, want 10, 5", s.Rules(), s.Skipped())
	}
}

func TestParse_published(t *testing.T) {
	utc := func(month time.Month, day, hour, minute, sec int) time.Time {
		return time.Date(2026, month, day, hour, minute, sec, 0, time.UTC)
	}
	for text, want := range map[string]time.Time{
		"! Title: x\n! Last modified: 27 Dec 2026 23:05 UTC\n||a.example^":     utc(12, 27, 23, 5, 0),
		"! Last modified: 2026-12-28T05:06:54+0000":                            utc(12, 28, 5, 6, 54),
		"# last updated:     Fri, 18 Dec 2026 18:55:06 GMT":                    utc(12, 18, 18, 55, 6),
		"# Generated: 2026-12-28T05:03:29Z":                                    utc(12, 28, 5, 3, 29),
		"# Updated: 2026-12-28T00:09:53Z\n# Expires: 12 hours":                 utc(12, 28, 0, 9, 53),
		"# Date: 26 December 2026 21:00:37 (UTC)":                              utc(12, 26, 21, 0, 37),
		"# Updated: 12/21/2026  16:10 (4:10 PM CST)":                           utc(12, 21, 22, 10, 0),
		"# Updated: 7/4/2026  16:10 (4:10 PM CDT)":                             utc(7, 4, 21, 10, 0),
		"# Date: 1 May 2026 10:00:00 (UTC)\n# Date: 2 May 2026 10:00:00 (UTC)": utc(5, 1, 10, 0, 0),
		// Not sure, so none.
		"# start date: Fri, 06 Jun 2003 00:00:00":              {},
		"# Last modified: 27 Dec 2026 23:05 CEST":              {},
		"# Updated: 03/04/2026":                                {},
		"# Updated: daily":                                     {},
		"# Updated: 9999-12-31T23:59:59-01:00":                 {},
		"# Updated: 0000-01-01T00:00:00+01:00":                 {},
		"a.example\n# Date: 26 December 2026 21:00:37 (UTC)\n": {},
	} {
		if got := parse(t, text).Published(); !got.Equal(want) {
			t.Errorf("%q published %v, want %v", text, got, want)
		}
	}
}

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{
		"a.example": true, "_dmarc.a-b.example": true, "": false, "a..example": false, "a b.example": false,
		"ü.example": false, strings.Repeat("a", 64) + ".example": false, strings.Repeat("a.", 127) + "a": false,
	} {
		if got := ValidName(name); got != want {
			t.Errorf("ValidName(%q) = %v, want %v", name, got, want)
		}
	}
}

// server answers with body and status, both changeable while it runs.
type server struct {
	*httptest.Server
	body   atomic.Value
	status atomic.Int64
}

func newServer(t *testing.T, body string) *server {
	s := &server{}
	s.body.Store(body)
	s.status.Store(http.StatusOK)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(s.status.Load()))
		_, _ = w.Write([]byte(s.body.Load().(string)))
	}))
	t.Cleanup(s.Close)
	return s
}

func options(t *testing.T) Options {
	return Options{
		Dir: t.TempDir(), Refresh: time.Hour, Client: http.DefaultClient, Log: slog.New(slog.DiscardHandler),
	}
}

// ads is a spec of class Nuisance per URL, with the ids 1 and up.
func ads(urls ...string) []ListSpec {
	var out []ListSpec
	for i, u := range urls {
		out = append(out, ListSpec{ID: int64(i + 1), URL: u, Class: Nuisance})
	}
	return out
}

// onePolicy sets the domains of every policy and leaves only DefaultPolicy, with every list a test here has.
func onePolicy(f *Filter, allow, block []string) {
	f.SetPolicies(allow, block, []PolicySpec{{ID: DefaultPolicy, Lists: []int64{1, 2, 3, 4, 5, 6, 7, 8, 9}}})
}

func newFilter(o Options, urls ...string) *Filter {
	f := New(o)
	onePolicy(f, nil, nil)
	f.SetLists(ads(urls...))
	return f
}

// updateAll downloads every list once and reports whether all succeeded.
func updateAll(t *testing.T, f *Filter) bool {
	for _, l := range f.lists {
		f.update(t.Context(), l)
	}
	return !slices.ContainsFunc(f.Lists(), func(l ListState) bool { return l.Error != "" })
}

func TestMatch_importantRules(t *testing.T) {
	a := newServer(t, "||tracker.example^$important\n||ads.example^$important")
	b := newServer(t, "@@||tracker.example^\n@@||ok.ads.example^$important")
	f := newFilter(options(t), a.URL, b.URL)
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	if !f.Match(DefaultPolicy, "tracker.example").Blocked {
		t.Error("a plain exception beat an important rule")
	}
	if !f.Match(DefaultPolicy, "ok.ads.example").Allowed || !f.Match(DefaultPolicy, "ads.example").Blocked {
		t.Error("an important exception must beat an important rule")
	}
}

func TestUpdate_refusesAListThatCollapsed(t *testing.T) {
	var big strings.Builder
	for i := range bigList {
		fmt.Fprintf(&big, "||a%d.example^\n", i)
	}
	s := newServer(t, big.String())
	f := newFilter(options(t), s.URL)
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	s.body.Store("Sorry, back soon.\nlists.example\n")
	if wait := f.update(t.Context(), f.lists[0]); wait != f.opt.Refresh {
		t.Errorf("next try after %v, want the normal refresh", wait)
	}
	if st := f.Lists()[0]; st.Rules != bigList || st.Error == "" {
		t.Errorf("state = %+v", st)
	}
	// The owner's own asking is no whole interval later.
	if !f.Refresh(1) || updateAll(t, f) || f.Lists()[0].Rules != bigList {
		t.Errorf("a download asked for took the small list: %+v", f.Lists()[0])
	}
	if !updateAll(t, f) || f.Lists()[0].Rules != 1 {
		t.Errorf("the list that stayed small was refused again: %+v", f.Lists()[0])
	}
}

func TestUpdate_aListSentAsHTML(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("||ads.example^"))
	}))
	defer srv.Close()
	if f := newFilter(options(t), srv.URL); !updateAll(t, f) {
		t.Errorf("refused: %+v", f.Lists()[0])
	}
}

func TestSecretsInARedirectStayInside(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/%zz?token=SECRET")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	f := newFilter(options(t), srv.URL)
	if updateAll(t, f) || strings.Contains(f.Lists()[0].Error, "SECRET") {
		t.Errorf("state = %+v", f.Lists()[0])
	}
}

func TestSecretsInAURLStayInside(t *testing.T) {
	s := newServer(t, "||ads.example^")
	var logged bytes.Buffer
	o := options(t)
	o.Log = slog.New(slog.NewTextHandler(&logged, nil))
	f := newFilter(o, strings.Replace(s.URL, "http://", "http://user:SECRET@", 1)+"/SECRET/pro.txt?token=SECRET")
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	s.Close()
	if updateAll(t, f) {
		t.Fatal("update of a closed server succeeded")
	}
	st := f.Lists()[0]
	if st.URL != s.URL+"/…/pro.txt" || f.Match(DefaultPolicy, "ads.example").Source != st.URL {
		t.Errorf("URL = %s", st.URL)
	}
	if strings.Contains(st.Error+logged.String(), "SECRET") || st.Error == "" {
		t.Errorf("error %q, log %s", st.Error, &logged)
	}
}

func TestMatch_precedence(t *testing.T) {
	a := newServer(t, "||ads.example^\n||both.example^\n||forced.example^")
	b := newServer(t, "@@||both.example^\n@@||forced.example^")
	f := newFilter(options(t), a.URL, b.URL)
	onePolicy(f, []string{"ok.ads.example"}, []string{"forced.example"})
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	for name, want := range map[string]Verdict{
		"x.ads.example":    {Blocked: true, Rule: "ads.example", Source: a.URL, Class: Nuisance, ListID: 1},
		"x.ok.ads.example": {Allowed: true, Rule: "ok.ads.example", Source: "allow"},
		"both.example":     {Allowed: true, Rule: "both.example", Source: b.URL, Class: Nuisance, ListID: 2},
		"forced.example":   {Blocked: true, Rule: "forced.example", Source: "block"},
		"free.example":     {},
	} {
		if got := f.Match(DefaultPolicy, name); got != want {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
}

func TestUpdate_failureKeepsTheLastGoodRules(t *testing.T) {
	s := newServer(t, "||ads.example^")
	f := newFilter(options(t), s.URL)
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	good := f.Lists()[0]
	for _, tc := range []struct {
		status int
		body   string
	}{{http.StatusBadGateway, "||x.example^"}, {http.StatusOK, "<html>sign in</html>"}} {
		s.status.Store(int64(tc.status))
		s.body.Store(tc.body)
		if updateAll(t, f) {
			t.Errorf("%+v counted as a success", tc)
		}
		if !f.Match(DefaultPolicy, "ads.example").Blocked {
			t.Errorf("%+v dropped the rules", tc)
		}
		if st := f.Lists()[0]; st.Error == "" || st.UpdatedAt != good.UpdatedAt || st.Rules != 1 {
			t.Errorf("state after %+v = %+v", tc, st)
		}
	}
	s.body.Store("||new.example^")
	if !updateAll(t, f) || f.Lists()[0].Error != "" {
		t.Errorf("no recovery: %+v", f.Lists()[0])
	}
}

func TestSetLists_startsWithTheStoredCopy(t *testing.T) {
	s := newServer(t, "! Last modified: 27 Dec 2026 23:05 UTC\n||ads.example^")
	o := options(t)
	before := newFilter(o, s.URL)
	updateAll(t, before)
	s.Close()
	f := newFilter(o, s.URL)
	if at := f.Lists()[0].PublishedAt; at.IsZero() || !at.Equal(before.Lists()[0].PublishedAt) {
		t.Errorf("published %v, before the restart %v", at, before.Lists()[0].PublishedAt)
	}
	if !f.Match(DefaultPolicy, "ads.example").Blocked || f.Lists()[0].UpdatedAt.IsZero() {
		t.Errorf("stored list not in use: %+v", f.Lists())
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// slowBody brings a rule each time pause is over, left times, then nothing until ctx ends.
type slowBody struct {
	ctx   context.Context
	pause time.Duration
	left  int
	ends  bool // after the last rule, in place of a stall
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		if b.ends {
			return 0, io.EOF
		}
		<-b.ctx.Done()
		return 0, b.ctx.Err()
	}
	select {
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	case <-time.After(b.pause):
	}
	b.left--
	return copy(p, fmt.Sprintf("||ads%d.example^\n", b.left)), nil
}

func (*slowBody) Close() error { return nil }

func TestUpdate_aSlowDownload(t *testing.T) {
	for name, tc := range map[string]struct {
		body  slowBody
		error string
		took  time.Duration
	}{
		"slow, but it comes": {slowBody{pause: stallTimeout - time.Second, left: 10, ends: true}, "", 10 * (stallTimeout - time.Second)},
		"stops midway":       {slowBody{pause: time.Second, left: 10}, errStalled.Error(), 10*time.Second + stallTimeout},
		"a trickle":          {slowBody{pause: time.Second, left: 1 << 30}, context.DeadlineExceeded.Error(), downloadTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := options(t)
				o.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					body := tc.body
					body.ctx = r.Context()
					return &http.Response{StatusCode: http.StatusOK, Body: &body}, nil
				})}
				f := newFilter(o, "http://lists.example/a")
				start := time.Now()
				updateAll(t, f)
				if got := f.Lists()[0]; got.Error != tc.error || time.Since(start) != tc.took {
					t.Errorf("error %q after %v, want %q after %v", got.Error, time.Since(start), tc.error, tc.took)
				}
			})
		})
	}
}

func TestRun_retriesSoonerAfterAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var at []time.Duration
		healthy := 0
		o := options(t)
		o.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if r.URL.Path == "/healthy" {
				healthy++
			} else if at = append(at, time.Since(start)); len(at) == 1 {
				rec.WriteHeader(http.StatusBadGateway)
			}
			_, _ = rec.WriteString("||ads.example^")
			return rec.Result(), nil
		})}
		go newFilter(o, "http://lists.example/a", "http://lists.example/healthy").Run(t.Context())
		time.Sleep(retryAfter + o.Refresh + time.Second)
		synctest.Wait()
		if len(at) != 3 || at[0] != 0 || at[1] != retryAfter || at[2] != retryAfter+o.Refresh {
			t.Errorf("downloads at %v", at)
		}
		if healthy != 2 {
			t.Errorf("the healthy list was downloaded %d times, want 2", healthy)
		}
	})
}

func TestRun_afterARestartCountsFromTheStoredCopy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		o := options(t)
		got := make(map[string]time.Duration) // the first download of each
		o.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if _, ok := got[r.URL.Path]; !ok {
				got[r.URL.Path] = time.Since(start)
			}
			rec := httptest.NewRecorder()
			_, _ = rec.WriteString("||new.example^")
			return rec.Result(), nil
		})}
		var urls []string
		for _, c := range []struct {
			path, body string
			age        time.Duration
		}{
			{"/fresh", "||old.example^", 20 * time.Minute},
			{"/overdue", "||old.example^", 3 * time.Hour},
			{"/future", "||old.example^", -48 * time.Hour},
			{"/empty", "", 20 * time.Minute},
			{"/none", "", 0},
		} {
			u := "http://lists.example" + c.path
			urls = append(urls, u)
			if c.path == "/none" {
				continue
			}
			file := New(o).path(u)
			if err := os.WriteFile(file, []byte(c.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(file, start, start.Add(-c.age)); err != nil {
				t.Fatal(err)
			}
		}
		go newFilter(o, urls...).Run(t.Context())
		time.Sleep(o.Refresh)
		synctest.Wait()
		want := map[string]time.Duration{
			"/fresh": o.Refresh - 20*time.Minute, "/overdue": 0, "/future": 0, "/empty": 0, "/none": 0,
		}
		if !maps.Equal(got, want) {
			t.Errorf("first downloads after %v, want %v", got, want)
		}
	})
}

func TestRun_noticesAClockSetRight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := options(t)
		downloads := 0
		o.Client = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			downloads++
			rec := httptest.NewRecorder()
			_, _ = rec.WriteString("||ads.example^")
			return rec.Result(), nil
		})}
		const u = "http://lists.example/a"
		file := New(o).path(u)
		if err := os.WriteFile(file, []byte("||ads.example^"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, time.Now(), time.Now()); err != nil {
			t.Fatal(err)
		}
		f := newFilter(o, u)
		go f.Run(t.Context())
		time.Sleep(time.Second)
		synctest.Wait()
		if downloads != 0 {
			t.Fatalf("%d downloads of a fresh list", downloads)
		}
		// The fake clock cannot jump ahead, so the list's time moves back instead.
		f.mu.Lock()
		f.lists[0].due = time.Now().Add(-24 * time.Hour)
		f.mu.Unlock()
		time.Sleep(clockCheck)
		synctest.Wait()
		if downloads != 1 {
			t.Errorf("%d downloads after the clock was set right, want 1", downloads)
		}
	})
}

// running starts Run and returns the channel that gets every OnUpdate.
func running(t *testing.T, o Options) (*Filter, <-chan ListState) {
	updates := make(chan ListState, 100)
	o.OnUpdate = func(st ListState) { updates <- st }
	f := newFilter(o)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		waittest.Done(t, "the end of Run", done)
	})
	return f, updates
}

func TestRun_listsChangeWhileItRuns(t *testing.T) {
	a, b := newServer(t, "||a.example^"), newServer(t, "||b.example^")
	f, updates := running(t, options(t))
	f.SetLists(ads(a.URL))
	if st := waittest.Recv(t, "the first list", updates); st.ID != 1 || st.Rules != 1 || !f.Match(DefaultPolicy, "a.example").Blocked {
		t.Errorf("first list = %+v", st)
	}
	// Refresh is an hour: only the wake-up can bring the second one within the guard.
	f.SetLists([]ListSpec{{ID: 7, URL: b.URL, Class: Threat}, {ID: 1, URL: a.URL, Class: Nuisance}})
	if st := waittest.Recv(t, "the second list", updates); st.ID != 7 || st.Class != Threat || st.URL != b.URL {
		t.Errorf("second list = %+v", st)
	}
	if st := f.Lists(); len(st) != 2 || st[0].ID != 7 || st[1].ID != 1 {
		t.Errorf("lists = %+v, want the order of SetLists", st)
	}
	f.SetLists([]ListSpec{{ID: 7, URL: b.URL, Class: Threat}})
	if f.Match(DefaultPolicy, "a.example").Blocked || !f.Match(DefaultPolicy, "b.example").Blocked || len(f.Lists()) != 1 {
		t.Errorf("after the removal: %+v", f.Lists())
	}
}

// The transport answers only once the download is cancelled, and then with a good list: the removal has to end the
// download, or the next list waits for it, and its result must not come back.
func TestRun_aListRemovedDuringItsDownload(t *testing.T) {
	started := make(chan struct{})
	o := options(t)
	o.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if r.URL.Path == "/slow" {
			close(started)
			<-r.Context().Done()
		}
		_, _ = rec.WriteString("||" + strings.TrimPrefix(r.URL.Path, "/") + ".example^")
		return rec.Result(), nil
	})}
	f, updates := running(t, o)
	f.SetLists(ads("http://lists.example/slow"))
	waittest.Done(t, "the slow download", started)
	f.SetLists(ads("http://lists.example/next"))
	if st := waittest.Recv(t, "the next list", updates); st.URL != "http://lists.example/next" {
		t.Errorf("update of %s, want only the next list's", st.URL)
	}
	if f.Match(DefaultPolicy, "slow.example").Blocked || !f.Match(DefaultPolicy, "next.example").Blocked || len(f.Lists()) != 1 {
		t.Errorf("lists = %+v", f.Lists())
	}
}

func TestRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var (
			mu   sync.Mutex
			at   []time.Duration // the downloads of /a
			gate chan struct{}   // nil: answered at once
		)
		var inFlight atomic.Int64
		o := options(t)
		o.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/a" {
				if inFlight.Add(1) > 1 {
					t.Error("two downloads at once")
				}
				defer inFlight.Add(-1)
				mu.Lock()
				at = append(at, time.Since(start))
				wait := gate
				mu.Unlock()
				if wait != nil {
					<-wait
				}
			}
			rec := httptest.NewRecorder()
			_, _ = rec.WriteString("||ads.example^")
			return rec.Result(), nil
		})}
		f := New(o)
		f.SetLists([]ListSpec{
			{ID: 1, URL: "http://lists.example/b", Class: Nuisance}, {ID: 2, URL: "http://lists.example/a", Class: Nuisance},
			pasted(3, Nuisance, "x.example"),
		})
		go f.Run(t.Context())
		want := func(what string, want ...time.Duration) {
			t.Helper()
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(at, want) {
				t.Fatalf("%s: downloads at %v, want %v", what, at, want)
			}
		}
		want("start", 0)

		time.Sleep(time.Minute)
		if !f.Refresh(2) {
			t.Fatal("refused")
		}
		want("asked", 0, time.Minute)
		if f.Refresh(3) || f.Refresh(9) {
			t.Error("a pasted or an unknown list was taken")
		}
		want("nothing to download", 0, time.Minute)

		// Asked twice during its download: one more, after it.
		held := make(chan struct{})
		mu.Lock()
		gate = held
		mu.Unlock()
		f.Refresh(2)
		want("asked again", 0, time.Minute, time.Minute)
		f.Refresh(2)
		f.Refresh(2)
		want("during the download", 0, time.Minute, time.Minute)
		time.Sleep(time.Second)
		close(held)
		const late = time.Minute + time.Second
		want("after the download", 0, time.Minute, time.Minute, late)

		time.Sleep(o.Refresh)
		want("an interval later", 0, time.Minute, time.Minute, late, late+o.Refresh)
	})
}

func TestSetLists_aKnownURLKeepsItsState(t *testing.T) {
	s := newServer(t, "||ads.example^")
	o := options(t)
	f := newFilter(o, s.URL)
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	want := f.Lists()[0]
	want.ID, want.Class = 9, Threat
	// Without the stored copy the state can only come from the list itself.
	if err := os.Remove(f.path(s.URL)); err != nil {
		t.Fatal(err)
	}
	f.SetLists([]ListSpec{{ID: 9, URL: s.URL, Class: Threat}, {ID: 10, URL: s.URL, Class: Nuisance}})
	if got := f.Lists(); len(got) != 1 || got[0] != want {
		t.Errorf("lists = %+v, want only %+v", got, want)
	}
	if v := f.Match(DefaultPolicy, "ads.example"); v.Class != Threat || v.ListID != 9 {
		t.Errorf("verdict = %+v", v)
	}
	f.SetLists(nil)
	f.SetLists(ads(s.URL))
	if st := f.Lists()[0]; st.Rules != 0 || !st.UpdatedAt.IsZero() {
		t.Errorf("a list added again kept its old state: %+v", st)
	}
}

func TestMatch_threatBeatsAds(t *testing.T) {
	a := newServer(t, "||both.example^\n||fine.example^\n||forced.example^$important\n||ads.example^$important")
	b := newServer(t, "||both.example^\n||fine.example^\n||mine.example^\n||x.forced.example^")
	f := New(options(t))
	f.SetLists([]ListSpec{{ID: 1, URL: a.URL, Class: Nuisance}, {ID: 2, URL: b.URL, Class: Threat}})
	onePolicy(f, []string{"fine.example"}, []string{"mine.example", "own.example"})
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	threat := func(rule string) Verdict {
		return Verdict{Blocked: true, Rule: rule, Source: b.URL, Class: Threat, ListID: 2}
	}
	mine := threat("mine.example")
	mine.OwnBlock = "mine.example"
	for name, want := range map[string]Verdict{
		"both.example":     threat("both.example"),
		"x.forced.example": threat("x.forced.example"), // an important rule of the ads list decides first
		"mine.example":     mine,                       // and so does the owner's own
		"own.example":      {Blocked: true, Rule: "own.example", Source: "block"},
		"ads.example":      {Blocked: true, Rule: "ads.example", Source: a.URL, Class: Nuisance, ListID: 1},
	} {
		if got := f.Match(DefaultPolicy, name); got != want {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
	if got := f.Match(DefaultPolicy, "fine.example"); !got.Allowed || got.Blocked {
		t.Errorf("an allow rule lost to a threat list: %+v", got)
	}
}

// A nuisance list's exception keeps a site working, it does not say that a threat list is wrong.
func TestMatch_exceptionsAcrossClasses(t *testing.T) {
	a := newServer(t, `@@||cdn.example^
@@||forced.example^$important
@@||free.example^
@@||both.example^
||fine.example^
||hard.example^$important`)
	b := newServer(t, `||cdn.example^
||forced.example^
||own.example^
||fixed.example^
@@||fixed.example^
||strict.example^$important
@@||strict.example^
@@||both.example^
@@||fine.example^
@@||hard.example^`)
	f := New(options(t))
	f.SetLists([]ListSpec{{ID: 1, URL: a.URL, Class: Nuisance}, {ID: 2, URL: b.URL, Class: Threat}})
	onePolicy(f, []string{"own.example"}, nil)
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	verdict := func(blocked bool, rule string) Verdict {
		return Verdict{Blocked: blocked, Allowed: !blocked, Rule: rule, Source: b.URL, Class: Threat, ListID: 2}
	}
	for name, want := range map[string]Verdict{
		"cdn.example":    verdict(true, "cdn.example"),
		"forced.example": verdict(true, "forced.example"),
		"strict.example": verdict(true, "strict.example"),
		"fixed.example":  verdict(false, "fixed.example"),
		"both.example":   verdict(false, "both.example"), // not the nuisance list's, which comes first
		"fine.example":   verdict(false, "fine.example"),
		"hard.example":   {Blocked: true, Rule: "hard.example", Source: a.URL, Class: Nuisance, ListID: 1},
		"free.example":   {Allowed: true, Rule: "free.example", Source: a.URL, Class: Nuisance, ListID: 1},
		"own.example":    {Allowed: true, Rule: "own.example", Source: "allow"},
	} {
		if got := f.Match(DefaultPolicy, name); got != want {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
}

func pasted(id int64, class Class, content string) ListSpec {
	return ListSpec{ID: id, Class: class, Content: content, Pasted: true}
}

// Every line of an allow list is an exception, against nuisance lists and nothing else.
func TestMatch_allowList(t *testing.T) {
	const listed = `||tree.example^
||hosts.example^
||plain.example^
||marked.example^
||strict.example^$important
||loud.example^$important
||bad.example^
||own.example^
`
	f := New(options(t))
	f.SetLists([]ListSpec{
		pasted(1, Nuisance, listed),
		pasted(2, Threat, "||bad.example^\n@@||vouched.example^"),
		pasted(3, Allow, `||tree.example^
0.0.0.0 hosts.example
plain.example
@@||marked.example^
||strict.example^
||loud.example^$important
||bad.example^$important
@@||bad.example^$important
||own.example^
||unlisted.example^
||vouched.example^
`),
	})
	onePolicy(f, nil, []string{"own.example"})
	allowed := func(rule string) Verdict { return Verdict{Allowed: true, Rule: rule, Class: Allow, ListID: 3} }
	for name, want := range map[string]Verdict{
		"x.tree.example":   allowed("tree.example"),
		"hosts.example":    allowed("hosts.example"),
		"x.hosts.example":  {Blocked: true, Rule: "hosts.example", Class: Nuisance, ListID: 1}, // a hosts line is the name alone
		"plain.example":    allowed("plain.example"),
		"marked.example":   allowed("marked.example"),
		"loud.example":     allowed("loud.example"),
		"unlisted.example": allowed("unlisted.example"),
		// As with a nuisance list's exception: important beats plain, a threat list and the owner's own rule beat both.
		"strict.example":  {Blocked: true, Rule: "strict.example", Class: Nuisance, ListID: 1},
		"bad.example":     {Blocked: true, Rule: "bad.example", Class: Threat, ListID: 2},
		"own.example":     {Blocked: true, Rule: "own.example", Source: "block"},
		"vouched.example": {Allowed: true, Rule: "vouched.example", Class: Threat, ListID: 2},
	} {
		if got := f.Match(DefaultPolicy, name); got != want {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
	if st := f.Lists()[2]; st.Rules != 11 || st.Class != Allow {
		t.Errorf("state = %+v", st)
	}
}

// Lists of these classes answer in Listed alone, each class for itself, and never in Match.
func TestListed(t *testing.T) {
	s := newServer(t, "||doh.example^\n||fixed.example^\n||strict.example^$important\n@@||strict.example^")
	f := New(options(t))
	f.SetPolicies(nil, nil, []PolicySpec{{ID: DefaultPolicy, Lists: []int64{1, 2, 3, 4, 5}}, {ID: 2}})
	f.SetLists([]ListSpec{
		{ID: 1, URL: s.URL, Class: Resolvers},
		pasted(2, Resolvers, "@@||fixed.example^"),
		pasted(3, Engines, "||search.example^\n@@||doh.example^\n@@||ads.example^\n@@||bad.example^"),
		pasted(4, Nuisance, "||ads.example^\n@@||search.example^"),
		pasted(5, Threat, "||bad.example^"),
	})
	f.update(t.Context(), f.lists[0]) // the only one that is not pasted
	for _, tc := range []struct {
		class Class
		name  string
		want  Verdict
	}{
		{Resolvers, "x.doh.example", Verdict{
			Blocked: true, Rule: "doh.example", Source: s.URL, Class: Resolvers, ListID: 1,
		}},
		{Resolvers, "fixed.example", Verdict{Allowed: true, Rule: "fixed.example", Class: Resolvers, ListID: 2}},
		{Resolvers, "strict.example", Verdict{
			Blocked: true, Rule: "strict.example", Source: s.URL, Class: Resolvers, ListID: 1,
		}},
		{Resolvers, "search.example", Verdict{}},
		{Resolvers, "bad.example", Verdict{}},
		{Engines, "search.example", Verdict{Blocked: true, Rule: "search.example", Class: Engines, ListID: 3}},
		{Engines, "strict.example", Verdict{}},
		{Threat, "strict.example", Verdict{}},
	} {
		if got := f.Listed(tc.class, tc.name); got != tc.want {
			t.Errorf("%s as %s = %+v, want %+v", tc.name, tc.class, got, tc.want)
		}
	}
	for _, policy := range []int64{DefaultPolicy, 2} {
		for _, name := range []string{"doh.example", "fixed.example", "strict.example"} {
			if got := f.Match(policy, name); got != (Verdict{}) {
				t.Errorf("%s in policy %d = %+v, want none", name, policy, got)
			}
		}
		if got := f.Match(policy, "search.example"); got.Blocked {
			t.Errorf("search.example in policy %d = %+v", policy, got)
		}
		if got := f.Match(policy, "bad.example"); !got.Blocked || got.Class != Threat {
			t.Errorf("bad.example in policy %d = %+v", policy, got)
		}
	}
	if got := f.Match(DefaultPolicy, "ads.example"); !got.Blocked { // no exception from a list Match does not see
		t.Errorf("ads.example = %+v", got)
	}

	f.SetLists([]ListSpec{{ID: 1, URL: s.URL, Class: Engines}}) // the class of a list in use can change
	if got := f.Listed(Resolvers, "doh.example"); got != (Verdict{}) {
		t.Errorf("a list that changed its class still answers for the old one: %+v", got)
	}
	if got := f.Listed(Engines, "doh.example"); !got.Blocked || got.Class != Engines {
		t.Errorf("a list that changed its class = %+v", got)
	}
}

// A skipped rule hides no other one, wherever that stands: in another list, in the same one, or above it.
func TestListedExcept(t *testing.T) {
	f := New(options(t))
	f.SetLists([]ListSpec{
		pasted(1, Engines, "||wide.example^\n||both.example^$important\n||a.both.example^\n||b.above.example^\n"+
			"@@||wide.fine.example^"),
		pasted(2, Engines, "||a.wide.example^\n||above.example^\n||wide.fine.example^\nexact.example"),
	})
	wide := []string{"wide.example", "both.example", "b.above.example", "wide.fine.example"}
	skip := func(domain string) bool { return slices.Contains(wide, domain) }
	blocked := func(rule string, id int64) Verdict {
		return Verdict{Blocked: true, Rule: rule, Class: Engines, ListID: id}
	}
	for _, tc := range []struct {
		name          string
		all, narrowed Verdict
	}{
		{"x.a.wide.example", blocked("wide.example", 1), blocked("a.wide.example", 2)},
		{"a.both.example", blocked("both.example", 1), blocked("a.both.example", 1)},
		{"b.above.example", blocked("b.above.example", 1), blocked("above.example", 2)},
		{"wide.example", blocked("wide.example", 1), Verdict{}},
		{"b.wide.example", blocked("wide.example", 1), Verdict{}},
		{"exact.example", blocked("exact.example", 2), blocked("exact.example", 2)},
		{"below.exact.example", Verdict{}, Verdict{}},
		// An exception is never skipped.
		{"wide.fine.example", Verdict{Allowed: true, Rule: "wide.fine.example", Class: Engines, ListID: 1},
			Verdict{Allowed: true, Rule: "wide.fine.example", Class: Engines, ListID: 1}},
	} {
		if got := f.Listed(Engines, tc.name); got != tc.all {
			t.Errorf("%s = %+v, want %+v", tc.name, got, tc.all)
		}
		if got := f.ListedExcept(Engines, tc.name, skip); got != tc.narrowed {
			t.Errorf("%s without the wide rules = %+v, want %+v", tc.name, got, tc.narrowed)
		}
	}
}

// The same list blocks in one policy and is only asked for the others.
func TestListedIn(t *testing.T) {
	f := New(options(t))
	f.SetPolicies(nil, nil, []PolicySpec{{ID: 7, Lists: []int64{1}}, {ID: 8}})
	f.SetLists([]ListSpec{
		pasted(1, Nuisance, "||a.example^\n@@||fine.a.example^"), pasted(2, Nuisance, "||b.example^\n@@||a.example^"),
	})
	for _, tc := range []struct {
		ids  []int64
		name string
		want bool
	}{
		{[]int64{1}, "x.a.example", true},
		{[]int64{1}, "fine.a.example", false},
		{[]int64{1}, "b.example", false}, // on another list
		{[]int64{1, 2}, "b.example", true},
		{[]int64{1, 2}, "a.example", false}, // the other one's exception
		{[]int64{3}, "a.example", false},
		{nil, "a.example", false},
	} {
		if got := f.ListedIn(tc.ids, tc.name); got != tc.want {
			t.Errorf("%s in %v = %v, want %v", tc.name, tc.ids, got, tc.want)
		}
	}
	if !f.Match(7, "a.example").Blocked || f.Match(8, "a.example").Blocked {
		t.Error("the list has to block in its own policy only")
	}
}

func TestSetLists_theClassOfAListInUseChanges(t *testing.T) {
	s := newServer(t, "||ads.example^")
	f := newFilter(options(t), s.URL)
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	for _, class := range []Class{Allow, Threat, Allow, Nuisance} {
		f.SetLists([]ListSpec{{ID: 1, URL: s.URL, Class: class}})
		want := Verdict{
			Blocked: class != Allow, Allowed: class == Allow, Rule: "ads.example", Source: s.URL, Class: class, ListID: 1,
		}
		if got := f.Match(DefaultPolicy, "ads.example"); got != want {
			t.Errorf("as %s = %+v, want %+v", class, got, want)
		}
		if st := f.Lists()[0]; st.Rules != 1 || st.UpdatedAt.IsZero() {
			t.Errorf("as %s: %+v", class, st)
		}
	}
}

func TestSetLists_pasted(t *testing.T) {
	f := newFilter(options(t))
	f.SetLists([]ListSpec{pasted(1, Nuisance, "||one.example^\nno rule"), pasted(2, Threat, "two.example"), pasted(3, Nuisance, "")})
	want := []ListState{
		{ID: 1, Class: Nuisance, Rules: 1, Skipped: 1}, {ID: 2, Class: Threat, Rules: 1},
		{ID: 3, Class: Nuisance, Error: "no usable rule in the list"},
	}
	if got := f.Lists(); !slices.Equal(got, want) {
		t.Errorf("lists = %+v, want %+v", got, want)
	}
	if !f.Match(DefaultPolicy, "one.example").Blocked || f.Match(DefaultPolicy, "two.example").ListID != 2 {
		t.Error("a pasted list does not block")
	}

	kept := f.lists[1]
	f.SetLists([]ListSpec{pasted(1, Nuisance, "new.example"), pasted(2, Nuisance, "two.example")})
	if f.Match(DefaultPolicy, "one.example").Blocked || !f.Match(DefaultPolicy, "new.example").Blocked {
		t.Error("the old content is still in use")
	}
	if f.lists[1] != kept || f.Match(DefaultPolicy, "two.example").Class != Nuisance {
		t.Error("the same content was parsed again, or kept its old class")
	}
	if files, err := os.ReadDir(f.opt.Dir); err != nil || len(files) > 0 {
		t.Errorf("stored %v, %v", files, err)
	}
}

func TestRun_neverDownloadsAPastedList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []string
		o := options(t)
		o.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			got = append(got, r.URL.String())
			rec := httptest.NewRecorder()
			_, _ = rec.WriteString("||ads.example^")
			return rec.Result(), nil
		})}
		o.OnUpdate = func(st ListState) {
			if st.ID != 2 {
				t.Errorf("update of %+v", st)
			}
		}
		f := New(o)
		f.SetLists([]ListSpec{pasted(1, Nuisance, "one.example"), {ID: 2, URL: "http://lists.example/a", Class: Nuisance}})
		go f.Run(t.Context())
		time.Sleep(o.Refresh + time.Second)
		synctest.Wait()
		if len(got) != 2 || got[0] != "http://lists.example/a" || got[1] != got[0] {
			t.Errorf("downloads = %q, want the other list's two", got)
		}
		f.SetLists([]ListSpec{pasted(1, Nuisance, "one.example")})
		if l, _ := f.nextDue(); l != nil {
			t.Errorf("due: %+v", l.state)
		}
	})
}

func TestMatch_policies(t *testing.T) {
	const a, b, unknown = DefaultPolicy, 2, 99
	lists := []ListSpec{
		pasted(1, Nuisance, "||ads.example^\n||excepted.example^\n||vouched.example^"),
		pasted(2, Threat, "||evil.example^\n||worse.example^\n||bad.example^\n@@||vouched.example^"),
		pasted(3, Allow, "||excepted.example^"),
		pasted(4, Nuisance, "||excepted.example^\n||social.example^"),
	}
	set := func(f *Filter) {
		f.SetPolicies(
			[]string{"worse.example", "free.example", "ads.example"}, []string{"never.example", "own.example"},
			[]PolicySpec{
				{ID: a, Allow: []string{"evil.example", "never.example"}, Lists: []int64{4, 3, 1}},
				{ID: b, Block: []string{"free.example", "x.own.example", "worse.example"}, Lists: []int64{4, 77}},
			})
	}
	before, after, late := New(options(t)), New(options(t)), New(options(t))
	set(before)
	before.SetLists(lists)
	after.SetLists(lists)
	set(after)
	late.SetLists(lists[:1])
	set(late)
	late.SetLists(lists)

	allow := func(rule string) Verdict { return Verdict{Allowed: true, Rule: rule, Source: "allow"} }
	block := func(rule string) Verdict { return Verdict{Blocked: true, Rule: rule, Source: "block"} }
	listed := func(id int64, class Class, rule string) Verdict {
		return Verdict{Blocked: true, Rule: rule, Class: class, ListID: id}
	}
	for _, tc := range []struct {
		why    string
		policy int64
		name   string
		want   Verdict
	}{
		{"own allow beats a threat list", a, "evil.example", allow("evil.example")},
		{"and only in its policy", b, "evil.example", listed(2, Threat, "evil.example")},
		{"own allow beats the block of all", a, "never.example", allow("never.example")},
		{"the block of all", b, "never.example", block("never.example")},
		{"the allow of all", a, "free.example", allow("free.example")},
		{"own block beats the allow of all", b, "free.example", block("free.example")},
		{"the allow of all beats a threat list", a, "worse.example", allow("worse.example")},
		{"not where the policy blocks: the threat list's", b, "worse.example", Verdict{
			Blocked: true, Rule: "worse.example", Class: Threat, ListID: 2, OwnBlock: "worse.example",
		}},
		{"the allow of all beats an ads list", a, "ads.example", allow("ads.example")},
		{"own block names its rule", b, "x.own.example", block("x.own.example")},
		{"threat list in every policy", a, "bad.example", listed(2, Threat, "bad.example")},
		{"threat list in every policy", b, "bad.example", listed(2, Threat, "bad.example")},
		{"the allow list of the policy", a, "excepted.example", Verdict{
			Allowed: true, Rule: "excepted.example", Class: Allow, ListID: 3,
		}},
		{"no allow list, the policy's first list", b, "excepted.example", listed(4, Nuisance, "excepted.example")},
		{"a threat list's exception", b, "vouched.example", Verdict{
			Allowed: true, Rule: "vouched.example", Class: Threat, ListID: 2,
		}},
		{"unknown is the default", unknown, "evil.example", allow("evil.example")},
		{"unknown is the default", unknown, "excepted.example", Verdict{
			Allowed: true, Rule: "excepted.example", Class: Allow, ListID: 3,
		}},
		{"no rule", b, "nothing.example", Verdict{}},
	} {
		for order, f := range map[string]*Filter{"policies first": before, "lists first": after, "a list later": late} {
			if got := f.Match(tc.policy, tc.name); got != tc.want {
				t.Errorf("%s (%s): %d, %s = %+v, want %+v", tc.why, order, tc.policy, tc.name, got, tc.want)
			}
		}
	}
}

func TestMatch_aListOfOnePolicy(t *testing.T) {
	f := New(options(t))
	f.SetLists([]ListSpec{pasted(1, Nuisance, "ads.example"), pasted(2, Threat, "bad.example")})
	f.SetPolicies(nil, nil, []PolicySpec{{ID: 5, Lists: []int64{1}}, {ID: 6}})
	// Policy 7 is unknown and there is no DefaultPolicy: nothing but what counts for all.
	for policy, want := range map[int64]bool{5: true, 6: false, 7: false, DefaultPolicy: false} {
		if got := f.Match(policy, "ads.example").Blocked; got != want {
			t.Errorf("policy %d blocks the ads list's name = %v, want %v", policy, got, want)
		}
		if !f.Match(policy, "bad.example").Blocked {
			t.Errorf("policy %d lets a threat through", policy)
		}
	}
	f.SetPolicies(nil, []string{"never.example"}, []PolicySpec{{ID: 6, Lists: []int64{1}}})
	if f.Match(5, "ads.example").Blocked || !f.Match(6, "ads.example").Blocked || !f.Match(5, "never.example").Blocked {
		t.Error("the old policies are still in use")
	}
}

func TestSetPolicies_replaces(t *testing.T) {
	f := New(options(t))
	onePolicy(f, []string{"a.example"}, []string{"b.example"})
	onePolicy(f, []string{"b.example"}, []string{"c.example"})
	if f.Match(DefaultPolicy, "a.example").Allowed || !f.Match(DefaultPolicy, "b.example").Allowed || !f.Match(DefaultPolicy, "c.example").Blocked {
		t.Error("the old rules are still in use")
	}
}

func TestUpdate_reportsEveryAttempt(t *testing.T) {
	s := newServer(t, "||ads.example^")
	var got []ListState
	o := options(t)
	var f *Filter
	o.OnUpdate = func(st ListState) {
		if f.Lists()[0] != st { // deadlocks if called with the lock held
			t.Errorf("reported %+v, in use %+v", st, f.Lists()[0])
		}
		got = append(got, st)
	}
	f = newFilter(o, s.URL)
	updateAll(t, f)
	s.status.Store(http.StatusBadGateway)
	updateAll(t, f)
	if len(got) != 2 || got[0].Error != "" || got[1].Error != "HTTP 502" || got[1].Rules != 1 ||
		got[1].UpdatedAt != got[0].UpdatedAt {
		t.Errorf("updates = %+v", got)
	}
}

// For the race detector: every caller at once while Run downloads.
func TestFilter_concurrentUse(t *testing.T) {
	a, b := newServer(t, "||a.example^"), newServer(t, "||b.example^")
	f, _ := running(t, options(t))
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for n := range 20 {
				if (n+i)%2 == 0 {
					f.SetLists(ads(a.URL, b.URL))
				} else {
					f.SetLists([]ListSpec{{ID: 5, URL: b.URL, Class: Threat}})
				}
				onePolicy(f, []string{"x.example"}, nil)
				f.Match(DefaultPolicy, "b.example")
				f.Lists()
			}
		})
	}
	wg.Wait()
	f.SetLists(ads(b.URL))
	waittest.For(t, "the list left over", func() bool { return f.Match(DefaultPolicy, "b.example").Blocked })
}

func stored(t *testing.T, f *Filter, url string) bool {
	t.Helper()
	_, err := os.Stat(f.path(url))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

func TestForget(t *testing.T) {
	s := newServer(t, "||ads.example^")
	var logged bytes.Buffer
	o := options(t)
	o.Log = slog.New(slog.NewTextHandler(&logged, nil))
	f := newFilter(o, s.URL+"/gone", s.URL+"/kept")
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	f.Forget(s.URL + "/gone")
	if !stored(t, f, s.URL+"/gone") {
		t.Fatal("the copy of a list in use is deleted")
	}
	f.SetLists(ads(s.URL + "/kept"))
	logged.Reset()
	for range 2 { // the second finds nothing to delete
		f.Forget(s.URL + "/gone")
	}
	if stored(t, f, s.URL+"/gone") || !stored(t, f, s.URL+"/kept") {
		t.Error("want only the removed list's copy deleted")
	}
	if logged.Len() > 0 {
		t.Errorf("logged %s", &logged)
	}

	// A directory that is not empty cannot be removed like a file.
	if err := os.MkdirAll(f.path(s.URL+"/SECRET/x.txt")+"/x", 0o750); err != nil {
		t.Fatal(err)
	}
	f.Forget(s.URL + "/SECRET/x.txt")
	if !strings.Contains(logged.String(), "not deleted") || strings.Contains(logged.String(), "SECRET") {
		t.Errorf("logged %q", &logged)
	}
}

// The list goes while its download is on the way, which then still ends well: the copy must not come back.
func TestForget_duringTheDownload(t *testing.T) {
	const url = "http://lists.example/a"
	var f *Filter
	o := options(t)
	o.Client = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		f.SetLists(nil)
		f.Forget(url)
		rec := httptest.NewRecorder()
		_, _ = rec.WriteString("||ads.example^")
		return rec.Result(), nil
	})}
	f = newFilter(o, url)
	l := f.lists[0]
	if set, err := f.download(t.Context(), *l); err != nil || set.Rules() != 1 {
		t.Fatalf("download = %v, %v", set, err)
	}
	if stored(t, f, url) {
		t.Error("the copy of a removed list came back")
	}
}

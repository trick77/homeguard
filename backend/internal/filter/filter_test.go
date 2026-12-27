package filter

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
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

func options(t *testing.T, urls ...string) Options {
	return Options{
		Lists: urls, Dir: t.TempDir(), Refresh: time.Hour, Client: http.DefaultClient, Log: slog.New(slog.DiscardHandler),
	}
}

// updateAll downloads every list once and reports whether all succeeded.
func updateAll(t *testing.T, f *Filter) bool {
	for i := range f.opt.Lists {
		f.update(t.Context(), i)
	}
	return !slices.ContainsFunc(f.Lists(), func(l ListState) bool { return l.Error != "" })
}

func TestMatch_importantRules(t *testing.T) {
	a := newServer(t, "||tracker.example^$important\n||ads.example^$important")
	b := newServer(t, "@@||tracker.example^\n@@||ok.ads.example^$important")
	f := New(options(t, a.URL, b.URL))
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	if !f.Match("tracker.example").Blocked {
		t.Error("a plain exception beat an important rule")
	}
	if !f.Match("ok.ads.example").Allowed || !f.Match("ads.example").Blocked {
		t.Error("an important exception must beat an important rule")
	}
}

func TestUpdate_refusesAListThatCollapsed(t *testing.T) {
	var big strings.Builder
	for i := range bigList {
		fmt.Fprintf(&big, "||a%d.example^\n", i)
	}
	s := newServer(t, big.String())
	f := New(options(t, s.URL))
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	s.body.Store("Sorry, back soon.\nlists.example\n")
	if wait := f.update(t.Context(), 0); wait != f.opt.Refresh {
		t.Errorf("next try after %v, want the normal refresh", wait)
	}
	if st := f.Lists()[0]; st.Rules != bigList || st.Error == "" {
		t.Errorf("state = %+v", st)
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
	if f := New(options(t, srv.URL)); !updateAll(t, f) {
		t.Errorf("refused: %+v", f.Lists()[0])
	}
}

func TestSecretsInARedirectStayInside(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/%zz?token=SECRET")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	f := New(options(t, srv.URL))
	if updateAll(t, f) || strings.Contains(f.Lists()[0].Error, "SECRET") {
		t.Errorf("state = %+v", f.Lists()[0])
	}
}

func TestSecretsInAURLStayInside(t *testing.T) {
	s := newServer(t, "||ads.example^")
	var logged bytes.Buffer
	o := options(t, strings.Replace(s.URL, "http://", "http://user:SECRET@", 1)+"/SECRET/pro.txt?token=SECRET")
	o.Log = slog.New(slog.NewTextHandler(&logged, nil))
	f := New(o)
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	s.Close()
	if updateAll(t, f) {
		t.Fatal("update of a closed server succeeded")
	}
	st := f.Lists()[0]
	if st.URL != s.URL+"/…/pro.txt" || f.Match("ads.example").Source != st.URL {
		t.Errorf("URL = %s", st.URL)
	}
	if strings.Contains(st.Error+logged.String(), "SECRET") || st.Error == "" {
		t.Errorf("error %q, log %s", st.Error, &logged)
	}
}

func TestMatch_precedence(t *testing.T) {
	a := newServer(t, "||ads.example^\n||both.example^\n||forced.example^")
	b := newServer(t, "@@||both.example^\n@@||forced.example^")
	o := options(t, a.URL, b.URL)
	o.Allow, o.Block = []string{"ok.ads.example"}, []string{"forced.example"}
	f := New(o)
	if !updateAll(t, f) {
		t.Fatal("update failed")
	}
	for name, want := range map[string]Verdict{
		"x.ads.example":    {Blocked: true, Rule: "ads.example", Source: a.URL},
		"x.ok.ads.example": {Allowed: true, Rule: "ok.ads.example", Source: "allow"},
		"both.example":     {Allowed: true, Rule: "both.example", Source: b.URL},
		"forced.example":   {Blocked: true, Rule: "forced.example", Source: "block"},
		"free.example":     {},
	} {
		if got := f.Match(name); got != want {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
}

func TestUpdate_failureKeepsTheLastGoodRules(t *testing.T) {
	s := newServer(t, "||ads.example^")
	f := New(options(t, s.URL))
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
		if !f.Match("ads.example").Blocked {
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

func TestNew_startsWithTheStoredCopy(t *testing.T) {
	s := newServer(t, "||ads.example^")
	o := options(t, s.URL)
	updateAll(t, New(o))
	s.Close()
	f := New(o)
	if !f.Match("ads.example").Blocked || f.Lists()[0].UpdatedAt.IsZero() {
		t.Errorf("stored list not in use: %+v", f.Lists())
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRun_retriesSoonerAfterAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var at []time.Duration
		healthy := 0
		o := options(t, "http://lists.example/a", "http://lists.example/healthy")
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
		go New(o).Run(t.Context())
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

func TestRun_withoutListsReturns(t *testing.T) {
	New(options(t)).Run(t.Context())
}

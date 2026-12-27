package filter

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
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
		"important.example": true,
		"rewrite.example":   false, "third.example": false, "page.example": false,
		"localhost": false, "0.0.0.0": false, "example": false,
	} {
		if got := s.blocks(name) != ""; got != blocked {
			t.Errorf("%s blocked = %v, want %v", name, got, blocked)
		}
	}
	if s.allows("x.ok.tree.example") != "ok.tree.example" {
		t.Error("the exception is missing")
	}
	if s.Rules() != 7 || s.Skipped() != 5 {
		t.Errorf("rules, skipped = %d, %d, want 7, 5", s.Rules(), s.Skipped())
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

func TestMatch_precedence(t *testing.T) {
	a := newServer(t, "||ads.example^\n||both.example^\n||forced.example^")
	b := newServer(t, "@@||both.example^\n@@||forced.example^")
	o := options(t, a.URL, b.URL)
	o.Allow, o.Block = []string{"ok.ads.example"}, []string{"forced.example"}
	f := New(o)
	if !f.Update(t.Context()) {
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
	if !f.Update(t.Context()) {
		t.Fatal("update failed")
	}
	good := f.Lists()[0]
	for _, tc := range []struct {
		status int
		body   string
	}{{http.StatusBadGateway, "||x.example^"}, {http.StatusOK, "<html>sign in</html>"}} {
		s.status.Store(int64(tc.status))
		s.body.Store(tc.body)
		if f.Update(t.Context()) {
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
	if !f.Update(t.Context()) || f.Lists()[0].Error != "" {
		t.Errorf("no recovery: %+v", f.Lists()[0])
	}
}

func TestNew_startsWithTheStoredCopy(t *testing.T) {
	s := newServer(t, "||ads.example^")
	o := options(t, s.URL)
	New(o).Update(t.Context())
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
		o := options(t, "http://lists.example/a")
		o.Client = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			at = append(at, time.Since(start))
			rec := httptest.NewRecorder()
			if len(at) == 1 {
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
	})
}

func TestRun_withoutListsReturns(t *testing.T) {
	New(options(t)).Run(t.Context())
}

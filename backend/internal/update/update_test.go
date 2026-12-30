package update

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

// fakeGitHub answers every request with status and body.
type fakeGitHub struct {
	mu     sync.Mutex
	status int
	body   string
	calls  atomic.Int64
}

func (g *fakeGitHub) set(status int, body string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status, g.body = status, body
}

func (g *fakeGitHub) RoundTrip(r *http.Request) (*http.Response, error) {
	g.calls.Add(1)
	g.mu.Lock()
	defer g.mu.Unlock()
	return &http.Response{
		StatusCode: g.status, Body: io.NopCloser(strings.NewReader(g.body)), Header: http.Header{}, Request: r,
	}, nil
}

// running runs f with a Checker for version whose Run is on, in a bubble.
func running(t *testing.T, version string, g *fakeGitHub, f func(t *testing.T, c *Checker)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		c := New(Options{
			DB: st.DB, HTTP: &http.Client{Transport: g}, Version: version, Log: slog.New(slog.DiscardHandler),
		})
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); c.Run(ctx) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		f(t, c)
	})
}

func state(t *testing.T, c *Checker) State {
	t.Helper()
	s, err := c.State(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func set(t *testing.T, c *Checker, on bool) {
	t.Helper()
	if err := c.SetEnabled(t.Context(), on); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
}

func TestAvailable(t *testing.T) {
	for _, tc := range []struct {
		running, latest string
		want            bool
	}{
		{"0.12.0", "0.13.0", true},
		{"0.9.0", "0.10.0", true}, // numbers, not text
		{"0.13.0", "0.13.0", false},
		{"1.0.0", "0.99.9", false},
	} {
		g := &fakeGitHub{status: 200, body: `{"tag_name":"` + tc.latest + `"}`}
		running(t, tc.running, g, func(t *testing.T, c *Checker) {
			s := state(t, c)
			if s.Available != tc.want || s.Latest != tc.latest || !s.Enabled || !s.Supported || s.LastError != "" ||
				!s.CheckedAt.Equal(time.Now()) || s.NotesURL != notesURL+tc.latest {
				t.Errorf("%s, latest %s: %+v", tc.running, tc.latest, s)
			}
		})
	}
}

func TestNoRelease_asksNothing(t *testing.T) {
	for _, version := range []string{"dev", "dev-0123456", ""} {
		g := &fakeGitHub{status: 200, body: `{"tag_name":"9.9.9"}`}
		running(t, version, g, func(t *testing.T, c *Checker) {
			time.Sleep(3 * checkEvery)
			if s := state(t, c); s.Supported || s.Available || g.calls.Load() != 0 {
				t.Errorf("%q: %+v after %d calls", version, s, g.calls.Load())
			}
		})
	}
}

func TestOncePerDay_andSwitch(t *testing.T) {
	g := &fakeGitHub{status: 200, body: `{"tag_name":"0.2.0"}`}
	running(t, "0.1.0", g, func(t *testing.T, c *Checker) {
		calls := func(when string, want int64) {
			t.Helper()
			synctest.Wait()
			if got := g.calls.Load(); got != want {
				t.Errorf("%s: %d calls, want %d", when, got, want)
			}
		}
		calls("at the start", 1)
		time.Sleep(checkEvery - time.Second)
		calls("before a day", 1)
		time.Sleep(time.Second)
		calls("after a day", 2)

		set(t, c, false)
		if s := state(t, c); s.Enabled || s.Available {
			t.Errorf("off: %+v", s)
		}
		set(t, c, true)
		calls("off and on again", 2)
		if s := state(t, c); !s.Enabled || !s.Available {
			t.Errorf("on again: %+v", s)
		}

		set(t, c, false)
		time.Sleep(5 * checkEvery)
		calls("while it is off", 2)
		set(t, c, true)
		calls("on after days", 3)
	})
}

func TestFailure(t *testing.T) {
	for _, tc := range []struct {
		status     int
		body, want string
	}{
		{403, `{"message":"rate limit"}`, "GitHub answered with status 403"},
		{200, `<html>`, "GitHub's answer cannot be read"},
		{200, `{}`, "GitHub's answer names no version"},
		{200, `{"tag_name":"1.0.0/../evil"}`, "GitHub's answer names no version"},
	} {
		g := &fakeGitHub{status: 200, body: `{"tag_name":"0.2.0"}`}
		running(t, "0.1.0", g, func(t *testing.T, c *Checker) {
			first := state(t, c).CheckedAt
			g.set(tc.status, tc.body)
			time.Sleep(checkEvery)
			synctest.Wait()
			// What was known stays.
			if s := state(t, c); s.LastError != tc.want || !s.Available || !s.CheckedAt.Equal(first) {
				t.Errorf("%s: %+v", tc.body, s)
			}
			g.set(200, `{"tag_name":"0.3.0"}`)
			time.Sleep(retryAfter)
			synctest.Wait()
			if s := state(t, c); s.LastError != "" || s.Latest != "0.3.0" {
				t.Errorf("after the retry: %+v", s)
			}
		})
	}
}

package httpapi

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/logring"
)

// line logs msg at t0 less age.
func (f *fixture) line(age time.Duration, level slog.Level, msg string, attrs ...any) {
	f.t.Helper()
	rec := slog.NewRecord(t0.Add(-age), level, msg, 0)
	rec.Add(attrs...)
	f.ok(logring.Wrap(slog.DiscardHandler, f.logs).Handle(f.t.Context(), rec))
}

func messages(b logsBody) []string {
	var out []string
	for _, l := range b.Logs {
		out = append(out, l.Msg)
	}
	return out
}

func TestLogs_filters(t *testing.T) {
	f := signedIn(t)
	f.line(4*time.Minute, slog.LevelDebug, "one", "mark", "x")
	f.line(3*time.Minute, slog.LevelInfo, "two", "mark", "x")
	f.line(2*time.Minute, slog.LevelWarn, "three", "mark", "x", "list", "Trackers")
	f.line(1*time.Minute, slog.LevelError, "four", "mark", "x")

	zoned := t0.Add(-3 * time.Minute).In(time.FixedZone("", 2*60*60)).Format(time.RFC3339)
	for _, c := range []struct {
		params url.Values
		want   []string
	}{
		{url.Values{}, []string{"four", "three", "two", "one"}},
		{url.Values{"level": {"debug"}}, []string{"four", "three", "two", "one"}},
		{url.Values{"level": {"info"}}, []string{"four", "three", "two"}},
		{url.Values{"level": {"warn"}}, []string{"four", "three"}},
		{url.Values{"level": {"error"}}, []string{"four"}},
		{url.Values{"since": {zoned}}, []string{"four", "three", "two"}},
		{url.Values{"since": {ago(3 * time.Minute)}, "until": {ago(time.Minute)}}, []string{"three", "two"}},
		{url.Values{"q": {" tRACKERS "}}, []string{"three"}},
		{url.Values{"q": {"four"}, "level": {"warn"}}, []string{"four"}},
	} {
		// The fixture's own lines carry the real time, which is after t0.
		if !c.params.Has("until") {
			c.params.Set("until", ago(0))
		}
		b := get[logsBody](f, "logs?"+c.params.Encode())
		if got := messages(b); !slices.Equal(got, c.want) || b.Next != nil {
			t.Errorf("%v = %q, next %v, want %q", c.params, got, b.Next, c.want)
		}
	}

	l := get[logsBody](f, "logs?q=trackers").Logs[0]
	if l.ID == 0 || !l.TS.Equal(t0.Add(-2*time.Minute)) || l.Level != "warn" || l.Attrs["list"] != "Trackers" {
		t.Errorf("line = %+v", l)
	}
	f.line(0, slog.LevelInfo, "bare")
	if body := f.call("GET", "logs?q=bare", "", 200).Body.String(); !strings.Contains(body, `"attrs":{}`) {
		t.Errorf("no attrs: %s", body)
	}
}

func TestLogs_pages(t *testing.T) {
	f := signedIn(t)
	for range 5 {
		f.line(0, slog.LevelInfo, "wanted")
		f.line(0, slog.LevelInfo, "other")
	}
	var ids []uint64
	path := "logs?q=wanted&limit=2"
	for page := 1; ; page++ {
		b := get[logsBody](f, path)
		for _, l := range b.Logs {
			ids = append(ids, l.ID)
		}
		if b.Next == nil {
			if page != 3 {
				t.Errorf("%d pages, want 3", page)
			}
			break
		}
		if page == 3 {
			t.Fatal("no end")
		}
		f.line(0, slog.LevelInfo, "wanted") // a new line shifts no page
		path = "logs?q=wanted&limit=2&before=" + *b.Next
	}
	if len(ids) != 5 {
		t.Fatalf("ids = %v, want 5", ids)
	}
	for i := 1; i < len(ids); i++ {
		if ids[i] != ids[i-1]-2 { // the others lie between
			t.Errorf("ids = %v", ids)
		}
	}
}

func TestLogs_defaultLimit(t *testing.T) {
	f := signedIn(t)
	for range logsPerPage + 1 {
		f.line(0, slog.LevelInfo, "x")
	}
	if b := get[logsBody](f, "logs"); len(b.Logs) != logsPerPage || b.Next == nil {
		t.Errorf("%d lines, next %v", len(b.Logs), b.Next)
	}
	if b := get[logsBody](f, "logs?q=x&limit=1000"); len(b.Logs) <= logsPerPage || b.Next != nil {
		t.Errorf("%d lines, next %v", len(b.Logs), b.Next)
	}
}

func TestLogs_invalid(t *testing.T) {
	f := signedIn(t)
	for _, q := range []string{
		"level=loud", "level=INFO%2B1", "since=yesterday", "until=2026-03-01", "before=x", "before=0", "before=-1",
		"limit=0", "limit=1001", "limit=x", "q=100%",
	} {
		f.call("GET", "logs?"+q, "", http.StatusBadRequest)
	}
}

func TestLogs_encodedPercent(t *testing.T) {
	f := signedIn(t)
	f.line(0, slog.LevelInfo, "disk 100% full")
	f.line(0, slog.LevelInfo, "disk 100 full")
	if got := messages(get[logsBody](f, "logs?q=100%25")); !slices.Equal(got, []string{"disk 100% full"}) {
		t.Errorf("lines = %q", got)
	}
}

func TestLogs_noRing(t *testing.T) {
	rec := httptest.NewRecorder()
	handler(api{}.logs).ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/logs", nil))
	if got := strings.TrimSpace(rec.Body.String()); rec.Code != 200 || got != `{"logs":[],"next":null}` {
		t.Errorf("%d %s", rec.Code, got)
	}
}

// The server's own lines, read with the token, which is in none of them.
func TestLogs_withTheToken(t *testing.T) {
	f := newTokenFixture(t, apiToken)
	f.call("GET", "logs", "", http.StatusUnauthorized)
	f.bearer = "Bearer " + apiToken
	id := f.call("GET", "overview", "", http.StatusOK).Header().Get("X-Request-Id")
	f.call("PUT", "pause", `{"minutes":5}`, http.StatusForbidden)

	b := get[logsBody](f, "logs?q="+id)
	if id == "" || len(b.Logs) != 1 || b.Logs[0].Attrs["request_id"] != id {
		t.Errorf("lines of request %q = %+v", id, b.Logs)
	}
	body := f.call("GET", "logs?limit=1000", "", http.StatusOK).Body.String()
	if !strings.Contains(body, "/api/v1/pause") {
		t.Errorf("the refused request is missing: %s", body)
	}
	if strings.Contains(f.bodies.String(), apiToken) {
		t.Error("the token got out")
	}
}

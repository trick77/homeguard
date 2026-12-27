package httpapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"github.com/trick77/ship/kit/version"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
)

func get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	f := filter.New(filter.Options{Dir: t.TempDir(), Log: log})
	f.SetLists([]filter.ListSpec{{ID: 1, URL: "https://lists.example/a.txt", Class: filter.Ads}})
	f.SetRules(nil, []string{"ads.example"})
	h := New(Options{
		Log: log, Dist: fstest.MapFS{"index.html": {Data: []byte("INDEX")}}, StartedAt: time.Unix(1000, 0).UTC(),
		Stats:  func() dnsproxy.Stats { return dnsproxy.Stats{Queries: 10, Blocked: 3, Cached: 4, Failed: 1} },
		Filter: f,
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestStatus(t *testing.T) {
	b := decode[statusBody](t, get(t, "/api/v1/status"))
	if b.Version != version.String() || b.Queries != 10 || b.Blocked != 3 || b.Cached != 4 || b.Failed != 1 {
		t.Errorf("status = %+v", b)
	}
	if len(b.Lists) != 1 || b.Lists[0].URL != "https://lists.example/a.txt" || b.Lists[0].UpdatedAt != nil {
		t.Errorf("lists = %+v", b.Lists)
	}
}

func TestLookup(t *testing.T) {
	want := lookupBody{Domain: "x.ads.example", Blocked: true, Rule: "ads.example", Source: "block"}
	if got := decode[lookupBody](t, get(t, "/api/v1/lookup?domain=X.Ads.example.")); got != want {
		t.Errorf("lookup = %+v, want %+v", got, want)
	}
	if got := decode[lookupBody](t, get(t, "/api/v1/lookup?domain=ok.example")); got.Blocked {
		t.Errorf("lookup = %+v", got)
	}
	if rec := get(t, "/api/v1/lookup?domain=no%20domain"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad domain = %d, want 400", rec.Code)
	}
}

func TestRoot_servesUIWithSecurityHeaders(t *testing.T) {
	rec := get(t, "/")
	if rec.Code != http.StatusOK || rec.Body.String() != "INDEX" {
		t.Errorf("/ = %d %q, want 200 and the shell", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != csp {
		t.Errorf("CSP = %q, want %q", got, csp)
	}
}

// An unknown API path must never come back as the UI's shell.
func TestUnknownAPIRouteIs404(t *testing.T) {
	if rec := get(t, "/api/v1/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("/api/v1/nope = %d, want 404", rec.Code)
	}
}

package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/trick77/ship/kit/spa"
)

func serve(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestHandler(t *testing.T) {
	h := Handler(fstest.MapFS{"index.html": {Data: []byte("INDEX")}, "icon.svg": {Data: []byte("<svg/>")}})
	for _, tc := range []struct {
		path string
		code int
		body string
	}{
		{"/", http.StatusOK, "INDEX"},
		{"/incidents", http.StatusOK, "INDEX"},
		{"/queries", http.StatusOK, "INDEX"},
		{"/statistics", http.StatusOK, "INDEX"},
		{"/devices", http.StatusOK, "INDEX"},
		{"/signals", http.StatusOK, "INDEX"},
		{"/profiles", http.StatusOK, "INDEX"},
		{"/lists", http.StatusOK, "INDEX"},
		{"/settings", http.StatusOK, "INDEX"},
		{"/lists/1", http.StatusNotFound, ""},
		{"/icon.svg", http.StatusOK, "<svg/>"},
		{"/foo", http.StatusNotFound, ""},
	} {
		rec := serve(h, tc.path)
		if rec.Code != tc.code || (tc.body != "" && rec.Body.String() != tc.body) {
			t.Errorf("%s = %d %q, want %d %q", tc.path, rec.Code, rec.Body.String(), tc.code, tc.body)
		}
	}
}

// A path only the UI knows works until the page is reloaded.
func TestRoutes_areThoseOfTheUI(t *testing.T) {
	source, err := os.ReadFile("../../ui/src/router.ts")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?s)export const paths = \[(.*?)\]`).FindSubmatch(source)
	if list == nil {
		t.Fatal("router.ts has no list of paths")
	}
	var paths []string
	for _, m := range regexp.MustCompile(`"([^"]*)"`).FindAllSubmatch(list[1], -1) {
		paths = append(paths, string(m[1]))
	}
	if !slices.Equal(routes, paths) {
		t.Errorf("routes = %q, the UI has %q", routes, paths)
	}
}

// The embedded dist is either a real build or only .gitkeep: both must serve /, one way or the other.
func TestDist_servesEitherState(t *testing.T) {
	want := http.StatusServiceUnavailable
	if spa.Built(Dist()) {
		want = http.StatusOK
	}
	if rec := serve(Handler(Dist()), "/"); rec.Code != want {
		t.Errorf("/ = %d, want %d", rec.Code, want)
	}
}

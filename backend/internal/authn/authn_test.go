package authn

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

const (
	secret = "0123456789abcdef0123456789abcdef"
	pass   = "correct horse"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// app is an Auth behind its routes, plus one guarded path.
type app struct {
	*Auth
	h http.Handler
}

// newApp has no login throttle unless throttled: its spacing would run in real time.
func newApp(t *testing.T, st *store.Store, throttled bool) *app {
	t.Helper()
	a, err := New(t.Context(), Options{Store: st, Secret: secret, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if !throttled {
		a.turns = nil
	}
	mux := http.NewServeMux()
	a.Routes(mux)
	mux.Handle("GET /guarded", a.Guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	return &app{Auth: a, h: mux}
}

func (a *app) from(addr, method, path, body string, ck *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = addr
	if ck != nil {
		r.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	return w
}

func (a *app) do(method, path, body string, ck *http.Cookie) *httptest.ResponseRecorder {
	return a.from("192.0.2.1:1000", method, path, body, ck)
}

func (a *app) post(t *testing.T, name, body string, ck *http.Cookie, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := a.do("POST", "/api/v1/auth/"+name, body, ck)
	if w.Code != want {
		t.Fatalf("%s: status %d (%s), want %d", name, w.Code, w.Body, want)
	}
	if want >= 400 {
		var b struct{ Error string }
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || b.Error == "" {
			t.Errorf("%s: body %q carries no error", name, w.Body)
		}
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: refused with a cookie", name)
		}
	}
	return w
}

func (a *app) guarded(t *testing.T, ck *http.Cookie, want int) {
	t.Helper()
	if w := a.do("GET", "/guarded", "", ck); w.Code != want {
		t.Errorf("guarded: status %d, want %d", w.Code, want)
	}
}

func (a *app) wantState(t *testing.T, ck *http.Cookie, setup, loggedIn bool) {
	t.Helper()
	w := a.do("GET", "/api/v1/auth/state", "", ck)
	var got map[string]bool
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || len(got) != 3 || got["setup"] != setup || got["loggedIn"] != loggedIn ||
		got["signedIn"] != loggedIn {
		t.Errorf("state = %d %s, want setup %v, loggedIn %v", w.Code, w.Body, setup, loggedIn)
	}
}

func cookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cks := w.Result().Cookies()
	if len(cks) != 1 {
		t.Fatalf("%d cookies, want 1", len(cks))
	}
	return cks[0]
}

func pw(p string) string { return `{"password":"` + p + `"}` }

func change(from, to string) string { return `{"old":"` + from + `","new":"` + to + `"}` }

func TestNew_shortSecret(t *testing.T) {
	_, err := New(t.Context(), Options{Store: openStore(t), Secret: secret[1:], Log: slog.New(slog.DiscardHandler)})
	if err == nil {
		t.Fatal("a 31-byte secret was accepted")
	}
}

// The tests run in parallel: bcrypt under the race detector takes about a second a run.
func TestSetup(t *testing.T) {
	t.Parallel()
	a := newApp(t, openStore(t), false)
	a.wantState(t, nil, false, false)
	a.post(t, "login", pw(pass), nil, http.StatusUnauthorized)

	ck := cookie(t, a.post(t, "setup", pw(pass), nil, http.StatusNoContent))
	if ck.Name != "app_session" || !ck.HttpOnly || ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" {
		t.Errorf("cookie = %+v", ck)
	}
	a.wantState(t, ck, true, true)
	a.wantState(t, nil, true, false)
	a.guarded(t, ck, http.StatusOK)

	a.post(t, "setup", pw("another password"), nil, http.StatusConflict)
	a.post(t, "login", pw(pass), nil, http.StatusNoContent)
}

func TestSetup_passwordLength(t *testing.T) {
	t.Parallel()
	a := newApp(t, openStore(t), false)
	for _, p := range []string{"", "123456789", "üüüüüüüüü", strings.Repeat("x", 73), strings.Repeat("ü", 37)} {
		a.post(t, "setup", pw(p), nil, http.StatusBadRequest)
	}
	a.wantState(t, nil, false, false)
	longest := strings.Repeat("x", 72)
	a.post(t, "setup", pw(longest), nil, http.StatusNoContent)
	// bcrypt alone would take it: it ignores the 73rd byte.
	a.post(t, "login", pw(longest+"y"), nil, http.StatusUnauthorized)
	a.post(t, "login", pw(longest), nil, http.StatusNoContent)
}

func TestSetup_bodyTooLarge(t *testing.T) {
	a := newApp(t, openStore(t), false)
	a.post(t, "setup", pw(strings.Repeat("x", 5000)), nil, http.StatusRequestEntityTooLarge)
}

// Two Auths on one database: past the process's own lock, the database decides.
func TestSetup_concurrent(t *testing.T) {
	t.Parallel()
	st := openStore(t)
	apps := []*app{newApp(t, st, false), newApp(t, st, false)}
	codes := make([]int, 6)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() { codes[i] = apps[i%2].do("POST", "/api/v1/auth/setup", pw(pass), nil).Code })
	}
	wg.Wait()
	won := 0
	for _, c := range codes {
		switch c {
		case http.StatusNoContent:
			won++
		case http.StatusConflict:
		default:
			t.Errorf("status %d, want 204 or 409", c)
		}
	}
	if won != 1 {
		t.Errorf("%d setups won, want 1: %v", won, codes)
	}
}

func TestLogin(t *testing.T) {
	t.Parallel()
	a := newApp(t, openStore(t), false)
	a.post(t, "setup", pw(pass), nil, http.StatusNoContent)
	a.post(t, "login", pw("wrong password"), nil, http.StatusUnauthorized)
	a.post(t, "login", pw(""), nil, http.StatusUnauthorized)
	a.post(t, "login", "{", nil, http.StatusBadRequest)
	a.guarded(t, cookie(t, a.post(t, "login", pw(pass), nil, http.StatusNoContent)), http.StatusOK)
}

func TestGuard_refuses(t *testing.T) {
	t.Parallel()
	a := newApp(t, openStore(t), false)
	ck := cookie(t, a.post(t, "setup", pw(pass), nil, http.StatusNoContent))
	w := a.do("GET", "/guarded", "", nil)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("no cookie: %d %s", w.Code, w.Body)
	}
	flipped := "A"
	if ck.Value[0] == 'A' {
		flipped = "B"
	}
	tampered := &http.Cookie{Name: ck.Name, Value: flipped + ck.Value[1:]}
	a.guarded(t, tampered, http.StatusUnauthorized)
	a.wantState(t, tampered, true, false)
}

func TestGuard_apiToken(t *testing.T) {
	t.Parallel()
	const token = "fedcba9876543210fedcba9876543210"
	st := openStore(t)
	a := newApp(t, st, false)
	ck := cookie(t, a.post(t, "setup", pw(pass), nil, http.StatusNoContent))
	for _, tt := range []struct {
		name, configured, method, header string
		cookie                           *http.Cookie
		want                             int
		readOnly                         bool
	}{
		{"read", token, "GET", "Bearer " + token, nil, 200, true},
		{"head", token, "HEAD", "Bearer " + token, nil, 200, true},
		{"lower-case scheme", token, "GET", "bearer " + token, nil, 200, true},
		{"write", token, "POST", "Bearer " + token, nil, 403, false},
		{"delete", token, "DELETE", "Bearer " + token, nil, 403, false},
		{"wrong token", token, "GET", "Bearer " + token[1:], nil, 401, false},
		{"wrong token, write", token, "POST", "Bearer " + token[1:], nil, 401, false},
		{"another scheme", token, "GET", "Basic " + token, nil, 401, false},
		{"no header", token, "GET", "", nil, 401, false},
		{"none configured", "", "GET", "Bearer " + token, nil, 401, false},
		{"none configured, empty", "", "GET", "Bearer ", nil, 401, false},
		{"session", token, "POST", "", ck, 200, false},
		{"session and token", token, "POST", "Bearer " + token, ck, 200, false},
	} {
		a.apiToken = tt.configured
		reached, readOnly := false, false
		h := a.Guard(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			reached, readOnly = true, ReadOnly(r.Context())
		}))
		r := httptest.NewRequest(tt.method, "/guarded", nil)
		if tt.header != "" {
			r.Header.Set("Authorization", tt.header)
		}
		if tt.cookie != nil {
			r.AddCookie(tt.cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.want || reached != (tt.want == http.StatusOK) || readOnly != tt.readOnly {
			t.Errorf("%s: status %d, reached %v, read only %v; want %d, read only %v",
				tt.name, w.Code, reached, readOnly, tt.want, tt.readOnly)
		}
	}
}

func TestGuard_logsRefusedToken(t *testing.T) {
	t.Parallel()
	const token = "fedcba9876543210fedcba9876543210"
	const wrong = "00000000000000000000000000000000"
	for _, configured := range []string{token, ""} {
		a := newApp(t, openStore(t), false)
		var out strings.Builder
		now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
		a.apiToken, a.log, a.now = configured, slog.New(slog.NewTextHandler(&out, nil)), func() time.Time { return now }
		// logged is what one request leaves in the log.
		logged := func(ip, header string) string {
			t.Helper()
			out.Reset()
			r := httptest.NewRequest("GET", "/guarded", nil)
			r.RemoteAddr = ip + ":1000"
			if header != "" {
				r.Header.Set("Authorization", header)
			}
			w := httptest.NewRecorder()
			a.h.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("configured %q, header %q: status %d, want 401", configured, header, w.Code)
			}
			return out.String()
		}
		wantLine := func(when, got, ip string) {
			t.Helper()
			if strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=WARN") ||
				!strings.Contains(got, `msg="API token refused" ip=`+ip+"\n") || strings.Contains(got, wrong) {
				t.Errorf("configured %q, %s: log %q", configured, when, got)
			}
		}

		if got := logged("192.0.2.1", ""); got != "" {
			t.Errorf("configured %q, no header: log %q", configured, got)
		}
		wantLine("first", logged("192.0.2.1", "Bearer "+wrong), "192.0.2.1")
		now = now.Add(refusedGap - 1)
		if got := logged("192.0.2.2", "Bearer "+wrong); got != "" { // another caller shares the minute
			t.Errorf("configured %q, within the minute: log %q", configured, got)
		}
		now = now.Add(1)
		wantLine("after the minute", logged("192.0.2.2", "Bearer "+wrong), "192.0.2.2")
		now = now.Add(-time.Hour)
		wantLine("clock set back", logged("192.0.2.1", "Bearer "+wrong), "192.0.2.1")
	}
}

// A cookie outlives the database it was issued for; the same secret must not make it valid on the next one.
func TestGuard_sessionOfAnotherDatabase(t *testing.T) {
	t.Parallel()
	old := newApp(t, openStore(t), false)
	ck := cookie(t, old.post(t, "setup", pw(pass), nil, http.StatusNoContent))
	a := newApp(t, openStore(t), false)
	a.guarded(t, ck, http.StatusUnauthorized)
	a.post(t, "setup", pw(pass), nil, http.StatusNoContent)
	a.guarded(t, ck, http.StatusUnauthorized)
}

func TestLogout(t *testing.T) {
	a := newApp(t, openStore(t), false)
	ck := cookie(t, a.post(t, "setup", pw(pass), nil, http.StatusNoContent))
	gone := cookie(t, a.post(t, "logout", "", ck, http.StatusNoContent))
	if gone.Name != ck.Name || gone.Value != "" || gone.MaxAge >= 0 || gone.Path != ck.Path {
		t.Errorf("cleared cookie = %+v", gone)
	}
}

func TestPassword(t *testing.T) {
	t.Parallel()
	const next = "battery staple"
	st := openStore(t)
	a := newApp(t, st, false)
	mine := cookie(t, a.post(t, "setup", pw(pass), nil, http.StatusNoContent))
	other := cookie(t, a.post(t, "login", pw(pass), nil, http.StatusNoContent))

	a.post(t, "password", change(pass, next), nil, http.StatusUnauthorized)
	a.post(t, "password", change("wrong password", next), mine, http.StatusBadRequest)
	a.post(t, "password", change(pass, "short"), mine, http.StatusBadRequest)
	a.post(t, "password", change(pass, strings.Repeat("x", 73)), mine, http.StatusBadRequest)
	a.guarded(t, other, http.StatusOK)

	renewed := cookie(t, a.post(t, "password", change(pass, next), mine, http.StatusNoContent))
	restarted := newApp(t, st, false)
	for _, a := range []*app{a, restarted} {
		a.guarded(t, renewed, http.StatusOK)
		a.guarded(t, other, http.StatusUnauthorized)
		a.guarded(t, mine, http.StatusUnauthorized)
		a.wantState(t, other, true, false)
		a.post(t, "login", pw(pass), nil, http.StatusUnauthorized)
		a.post(t, "login", pw(next), nil, http.StatusNoContent)
	}
	restarted.post(t, "setup", pw(pass), nil, http.StatusConflict)
}

func TestReset(t *testing.T) {
	t.Parallel()
	st := openStore(t)
	if err := Reset(t.Context(), st); !errors.Is(err, ErrNoPassword) {
		t.Errorf("without a password: %v, want ErrNoPassword", err)
	}
	old := cookie(t, newApp(t, st, false).post(t, "setup", pw(pass), nil, http.StatusNoContent))
	if err := Reset(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	a := newApp(t, st, false) // the restart
	a.wantState(t, old, false, false)
	a.post(t, "login", pw(pass), nil, http.StatusUnauthorized)
	// Even the same password again: the sessions of before stay out.
	a.guarded(t, cookie(t, a.post(t, "setup", pw(pass), nil, http.StatusNoContent)), http.StatusOK)
	a.guarded(t, old, http.StatusUnauthorized)
}

// The bubble's clock stands still while a login computes, so the production spacing gives exact counts. The database
// stays outside: a login does not touch it.
func TestLogin_throttled(t *testing.T) {
	t.Parallel()
	a := newApp(t, openStore(t), true)
	a.post(t, "setup", pw(pass), nil, http.StatusNoContent)
	synctest.Test(t, func(t *testing.T) {
		login := func(addr, p string) *httptest.ResponseRecorder {
			return a.from(addr, "POST", "/api/v1/auth/login", pw(p), nil)
		}
		answers := make([]*httptest.ResponseRecorder, 10)
		var neighbour *httptest.ResponseRecorder
		var wg sync.WaitGroup
		for i := range answers {
			wg.Go(func() { answers[i] = login("192.0.2.1:1000", "wrong password") })
		}
		wg.Go(func() { neighbour = login("192.0.2.2:1000", pass) })
		wg.Wait()

		codes := map[int]int{}
		for _, w := range answers {
			codes[w.Code]++
			if w.Code == http.StatusTooManyRequests && w.Header().Get("Retry-After") != "1" {
				t.Errorf("Retry-After = %q, want 1", w.Header().Get("Retry-After"))
			}
		}
		// One at once and one for each second of the queue.
		if codes[http.StatusUnauthorized] != 6 || codes[http.StatusTooManyRequests] != 4 {
			t.Errorf("answers = %v, want 6 401 and 4 429", codes)
		}
		if neighbour.Code != http.StatusNoContent {
			t.Errorf("another device during the burst: %d, want 204", neighbour.Code)
		}
		time.Sleep(time.Minute) // the bubble's clock
		if w := login("192.0.2.1:1000", pass); w.Code != http.StatusNoContent {
			t.Errorf("after the burst: %d, want 204", w.Code)
		}
	})
}

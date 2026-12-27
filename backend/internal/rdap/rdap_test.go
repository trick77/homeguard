package rdap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const registered = `{"events":[
	{"eventAction":"last changed","eventDate":"2026-01-02T03:04:05Z"},
	{"eventAction":"registration","eventDate":"2020-05-06T07:08:09Z"}]}`

// registry is a TLS server that is both the bootstrap registry (/dns.json) and
// the RDAP service of the TLD "test" (/rdap/).
type registry struct {
	*httptest.Server
	bootstraps atomic.Int32
	lookups    atomic.Int32
	down       atomic.Bool // the bootstrap file answers 503
}

func newRegistry(t *testing.T, lookup http.HandlerFunc) *registry {
	t.Helper()
	r := &registry{}
	mux := http.NewServeMux()
	mux.HandleFunc("/dns.json", func(w http.ResponseWriter, _ *http.Request) {
		r.bootstraps.Add(1)
		if r.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintf(w, `{"version":"1.0","services":[
			[["other","TEST"],["http://plain.invalid/","%s/rdap/"]],
			[["plain"],["http://plain.invalid/"]]]}`, r.URL)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		r.lookups.Add(1)
		lookup(w, req)
	})
	r.Server = httptest.NewTLSServer(mux)
	t.Cleanup(r.Close)
	return r
}

func (r *registry) client() *Client {
	return &Client{HTTP: r.Client(), Bootstrap: r.URL + "/dns.json"}
}

func answer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }
}

func TestRegistered(t *testing.T) {
	r := newRegistry(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/rdap/domain/example.test" {
			t.Errorf("path = %q", req.URL.Path)
		}
		if got := req.Header.Get("Accept"); got != "application/rdap+json" {
			t.Errorf("Accept = %q", got)
		}
		_, _ = io.WriteString(w, registered)
	})
	c := r.client()
	want := time.Date(2020, 5, 6, 7, 8, 9, 0, time.UTC)
	for range 3 {
		at, known, err := c.Registered(t.Context(), "Example.TEST.")
		if err != nil || !known || !at.Equal(want) {
			t.Fatalf("Registered = %v, %v, %v; want %v", at, known, err, want)
		}
	}
	if n := r.bootstraps.Load(); n != 1 {
		t.Errorf("bootstrap fetched %d times, want 1", n)
	}
}

func TestRegistered_noService(t *testing.T) {
	r := newRegistry(t, answer(registered))
	// "plain" has a service, but only over http.
	for _, domain := range []string{"example.nowhere", "example.plain"} {
		if _, known, err := r.client().Registered(t.Context(), domain); known || err != nil {
			t.Errorf("%s: known = %v, err = %v", domain, known, err)
		}
	}
	if n := r.lookups.Load(); n != 0 {
		t.Errorf("%d lookups, want 0", n)
	}
}

func TestRegistered_answers(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	// padded is a valid answer of exactly n bytes.
	padded := func(n int) http.HandlerFunc {
		return answer(registered + strings.Repeat(" ", n-len(registered)))
	}
	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		known   bool
		err     string // part of the error, empty for none
	}{
		"not found":        {handler: status(http.StatusNotFound)},
		"no registration":  {handler: answer(`{"events":[{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00Z"}]}`)},
		"no events":        {handler: answer(`{}`)},
		"rate limited":     {handler: status(http.StatusTooManyRequests), err: "status 429"},
		"server error":     {handler: status(http.StatusInternalServerError), err: "status 500"},
		"not JSON":         {handler: answer("<html>"), err: "invalid character"},
		"bad date":         {handler: answer(`{"events":[{"eventAction":"registration","eventDate":"soon"}]}`), err: "registration date"},
		"largest body":     {handler: padded(maxBody), known: true},
		"oversized body":   {handler: padded(maxBody + 1), err: "larger than"},
		"redirect to http": {handler: http.RedirectHandler("http://plain.invalid/", http.StatusFound).ServeHTTP, err: "away from https"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRegistry(t, tc.handler)
			_, known, err := r.client().Registered(t.Context(), "example.test")
			if known != tc.known {
				t.Errorf("known = %v, want %v", known, tc.known)
			}
			if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
				t.Errorf("err = %v, want %q", err, tc.err)
			}
			if n := r.lookups.Load(); n != 1 {
				t.Errorf("%d lookups, want 1", n)
			}
		})
	}
}

func TestRegistered_redirects(t *testing.T) {
	for hops, ok := range map[int]bool{3: true, 4: false} {
		r := newRegistry(t, func(w http.ResponseWriter, req *http.Request) {
			var hop int
			_, _ = fmt.Sscanf(req.URL.Path, "/hop/%d", &hop)
			if hop == hops {
				_, _ = io.WriteString(w, registered)
				return
			}
			http.Redirect(w, req, fmt.Sprintf("/hop/%d", hop+1), http.StatusFound)
		})
		_, known, err := r.client().Registered(t.Context(), "example.test")
		if known != ok || (err == nil) != ok {
			t.Errorf("%d redirects: known = %v, err = %v", hops, known, err)
		}
		if n := r.lookups.Load(); n != 4 {
			t.Errorf("%d redirects: %d requests, want 4", hops, n)
		}
	}
}

func TestRegistered_rejectsBadNames(t *testing.T) {
	r := newRegistry(t, answer(registered))
	c := r.client()
	for _, domain := range []string{
		"", ".", "test", "a..test", ".a.test", "a/b.test", "a b.test", "a?b.test", "a%2fb.test", "ä.test",
		strings.Repeat("a", 64) + ".test", strings.Repeat("a.", 130) + "test",
	} {
		if _, known, err := c.Registered(t.Context(), domain); known || err == nil {
			t.Errorf("%q: known = %v, err = %v; want an error", domain, known, err)
		}
	}
	if n := r.bootstraps.Load() + r.lookups.Load(); n != 0 {
		t.Errorf("%d requests, want 0", n)
	}
}

func TestBootstrap_httpRefused(t *testing.T) {
	srv := httptest.NewServer(answer(`{}`))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), Bootstrap: srv.URL}
	if _, _, err := c.Registered(t.Context(), "example.test"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("err = %v, want a refusal", err)
	}
}

func TestBootstrap_refresh(t *testing.T) {
	r := newRegistry(t, answer(registered))
	c := r.client()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c.Now = func() time.Time { return now }

	for _, step := range []struct {
		name    string
		advance time.Duration
		down    bool
		fetches int32 // so far
		err     bool
	}{
		{name: "none yet, fetch fails", down: true, fetches: 1, err: true},
		{name: "none yet, tried again at once", fetches: 2},
		{name: "still fresh", advance: bootstrapTTL - time.Second, fetches: 2},
		{name: "stale, refresh fails", advance: time.Second, down: true, fetches: 3},
		{name: "no retry within the hour", advance: bootstrapRetry - time.Second, down: true, fetches: 3},
		{name: "retry after an hour fails", advance: time.Second, down: true, fetches: 4},
		{name: "retry succeeds", advance: bootstrapRetry, fetches: 5},
		{name: "fresh again", advance: bootstrapTTL - time.Second, fetches: 5},
	} {
		now = now.Add(step.advance)
		r.down.Store(step.down)
		_, known, err := c.Registered(t.Context(), "example.test")
		if (err != nil) != step.err || known == step.err {
			t.Errorf("%s: known = %v, err = %v", step.name, known, err)
		}
		if n := r.bootstraps.Load(); n != step.fetches {
			t.Errorf("%s: %d fetches, want %d", step.name, n, step.fetches)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func respond(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

const fakeDirectory = `{"services":[[["test"],["https://rdap.invalid/"]]]}`

// The first caller gives up while the shared fetch runs; the others still get
// its result.
func TestBootstrap_concurrentFirstUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		release := make(chan struct{})
		c := &Client{HTTP: &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != defaultBootstrap {
				return respond(registered), nil
			}
			fetches.Add(1)
			select {
			case <-release:
				return respond(fakeDirectory), nil
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		})}}

		ctx, cancel := context.WithCancel(t.Context())
		first := make(chan error, 1)
		go func() {
			_, _, err := c.Registered(ctx, "example.test")
			first <- err
		}()
		synctest.Wait()

		const callers = 8
		results := make(chan error, callers)
		for range callers {
			go func() {
				_, known, err := c.Registered(t.Context(), "example.test")
				if err == nil && !known {
					err = errors.New("not known")
				}
				results <- err
			}()
		}
		synctest.Wait() // all of them wait for the fetch

		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled caller: err = %v", err)
		}
		close(release)
		for range callers {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		if n := fetches.Load(); n != 1 {
			t.Errorf("%d fetches, want 1", n)
		}
	})
}

func TestTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hang := "" // host that does not answer
		c := &Client{HTTP: &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == hang {
				<-req.Context().Done()
				return nil, req.Context().Err()
			}
			if req.URL.Host == "rdap.invalid" {
				return respond(registered), nil
			}
			return respond(fakeDirectory), nil
		})}}

		hang = "rdap.invalid"
		start := time.Now()
		_, _, err := c.Registered(t.Context(), "example.test")
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != callTimeout {
			t.Errorf("hanging registry: err = %v after %v", err, time.Since(start))
		}

		// A hanging refresh leaves time to ask with the old copy.
		hang = "data.iana.org"
		time.Sleep(bootstrapTTL) // the bubble's clock
		if _, known, err := c.Registered(t.Context(), "example.test"); !known || err != nil {
			t.Errorf("hanging refresh: known = %v, err = %v", known, err)
		}
	})
}

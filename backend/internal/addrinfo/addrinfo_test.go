package addrinfo

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/store"
)

const (
	apiKey = "lens-s3cret-key"
	day    = 24 * time.Hour
)

var t0 = time.Date(2026, 3, 1, 12, 30, 0, 0, time.UTC)

// call is a request the fake gateway got.
type call struct {
	auth    string
	queries []string
}

// fakeGateway answers every address as clean in AS 64500 unless answer is set.
type fakeGateway struct {
	mu     sync.Mutex
	calls  []call
	answer http.HandlerFunc
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var b whoisRequest
	if r.Method != http.MethodPost || r.URL.Path != "/api/v1/whois" || json.NewDecoder(r.Body).Decode(&b) != nil {
		http.Error(w, "not a lookup", http.StatusTeapot)
		return
	}
	g.mu.Lock()
	g.calls = append(g.calls, call{r.Header.Get("Authorization"), b.Queries})
	answer := g.answer
	g.mu.Unlock()
	if answer != nil {
		answer(w, r)
		return
	}
	_, _ = w.Write(clean(b.Queries))
}

func (g *fakeGateway) set(answer http.HandlerFunc) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.answer = answer
}

func (g *fakeGateway) asked() []call {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.calls)
}

func clean(addrs []string) []byte {
	matches := make([]string, 0, len(addrs))
	for _, a := range addrs {
		matches = append(matches, fmt.Sprintf(`{"query":%q,"threat":{"level":"clean","feed_count":0}}`, a))
	}
	return []byte(`{"results":[{"asn":64500,"as":null,"matches":[` + strings.Join(matches, ",") + `]}],
		"unmatched":[],"invalid":[]}`)
}

func reply(status int, body string, header ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// RoundTrip reaches the gateway without a network, which a synctest bubble cannot wait for.
func (g *fakeGateway) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, r)
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	return rec.Result(), nil
}

// rig is a Service with a key on a real database.
type rig struct {
	*Service
	t   *testing.T
	db  *sql.DB
	gw  *fakeGateway
	log *bytes.Buffer
	now time.Time // t0 unless a test moves it; not used in a bubble
	opt Options
}

func newRig(t *testing.T) *rig {
	t.Helper()
	gw := &fakeGateway{}
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	r := build(t, gw, srv.URL+"/", srv.Client(), true)
	t.Cleanup(func() { _ = r.db.Close() })
	return r
}

// inBubble runs f with the bubble's clock and without a network.
func inBubble(t *testing.T, f func(t *testing.T, r *rig)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		gw := &fakeGateway{}
		r := build(t, gw, "https://gateway.example", &http.Client{Transport: gw, Timeout: 15 * time.Second}, false)
		defer func() { _ = r.db.Close() }()
		f(t, r)
	})
}

func build(t *testing.T, gw *fakeGateway, url string, client *http.Client, ownClock bool) *rig {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, db: st.DB, gw: gw, log: &bytes.Buffer{}, now: t0}
	r.opt = Options{
		DB: st.DB, HTTP: client, URL: url, Key: bytes.Repeat([]byte{7}, 32), Log: slog.New(slog.NewTextHandler(r.log, nil)),
	}
	if ownClock {
		r.opt.Now = func() time.Time { return r.now }
	}
	r.Service, err = New(r.opt)
	r.ok(err)
	r.ok(r.SetKey(t.Context(), apiKey))
	return r
}

func (r *rig) ok(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

const freshFor = 7 * 24 * time.Hour

func (r *rig) lookup(status string, addrs ...string) []Info {
	r.t.Helper()
	infos, st, err := r.LookupWithin(r.t.Context(), addrs, freshFor)
	r.ok(err)
	if st.Status != status {
		r.t.Errorf("status = %+v, want %s", st, status)
	}
	return infos
}

func (r *rig) state(want State) {
	r.t.Helper()
	if got, err := r.State(r.t.Context()); err != nil || got != want {
		r.t.Errorf("state = %+v, %v, want %+v", got, err, want)
	}
}

func (r *rig) wantCalls(n int) {
	r.t.Helper()
	if got := r.gw.asked(); len(got) != n {
		r.t.Errorf("%d calls, want %d: %v", len(got), n, got)
	}
}

func (r *rig) rows() (n int) {
	r.t.Helper()
	r.ok(r.db.QueryRowContext(r.t.Context(), `SELECT count(*) FROM addr_info`).Scan(&n))
	return n
}

func TestLookup_mapsAndCaches(t *testing.T) {
	r := newRig(t)
	r.gw.set(reply(200, `{"new_field":1,"results":[
		{"asn":15169,"as":{"asn":15169,"organization":"Google LLC","country_code":"US","category":"business",
			"network_role":"content_network","ipv4_prefix_count":1234,
			"reputation":{"level":"good","flagged_percent":0.25,"flagged_ip_count":7}},
		 "matches":[{"query":"8.8.8.8","matched_prefix":"8.8.8.0/24","prefix_country_code":"US","ip_class":"dns_resolver",
			"hostname":"dns.google","threat":{"level":"suspicious","feed_count":2}}]},
		{"asn":64500,"as":null,"matches":[{"query":"203.0.113.7"}]}],
		"unmatched":[{"query":"192.0.2.1","bogon_type":"documentation","threat":{"level":"unknown","feed_count":0}}],
		"invalid":[{"query":"203.0.113.9","reason":"invalid_whois"}]}`))
	want := []Info{
		{Address: "192.0.2.1", CheckedAt: t0, Threat: ThreatUnknown},
		{
			Address: "8.8.8.8", CheckedAt: t0, Routed: true, ASN: 15169, Organization: "Google LLC", ASCountry: "US",
			Category: "business", NetworkRole: "content_network", Prefix: "8.8.8.0/24", PrefixCountry: "US",
			IPClass: "dns_resolver", Hostname: "dns.google", Threat: ThreatSuspicious, FeedCount: 2, Reputation: "good",
			FlaggedPercent: 0.25,
		},
		{Address: "203.0.113.7", CheckedAt: t0, Routed: true, ASN: 64500, Threat: ThreatUnknown},
		{Address: "203.0.113.8", CheckedAt: t0, Threat: ThreatUnknown}, // forgotten by the gateway, but billed
	}
	addrs := []string{"192.0.2.1", "::ffff:8.8.8.8", "8.8.8.8", "203.0.113.7", "203.0.113.8", "203.0.113.9"}
	if got := r.lookup(StatusReady, addrs...); !slices.Equal(got, want) {
		t.Errorf("details = %+v\nwant %+v", got, want)
	}
	calls := r.gw.asked()
	if len(calls) != 1 || calls[0].auth != "Bearer "+apiKey ||
		!slices.Equal(calls[0].queries, []string{"192.0.2.1", "8.8.8.8", "203.0.113.7", "203.0.113.8", "203.0.113.9"}) {
		t.Fatalf("calls = %v", calls)
	}
	if got := r.lookup(StatusReady, addrs[:5]...); !slices.Equal(got, want) {
		t.Errorf("from the cache = %+v\nwant %+v", got, want)
	}
	r.wantCalls(1)
}

func TestLookup_normalizes(t *testing.T) {
	r := newRig(t)
	r.gw.set(reply(200, `{"results":[{"asn":1,"as":{"asn":1,"reputation":{"level":"horrid","flagged_percent":1}},
		"matches":[{"query":"203.0.113.7","threat":{"level":"apocalyptic","feed_count":3}},{"query":"203.0.113.8"}]}],
		"unmatched":[{"query":"203.0.113.9"}],"invalid":[]}`))
	infos := r.lookup(StatusReady, "203.0.113.7", "203.0.113.8", "203.0.113.9")
	if len(infos) != 3 {
		t.Fatalf("details = %+v", infos)
	}
	for _, i := range infos {
		if i.Threat != ThreatUnknown || i.Reputation != "" {
			t.Errorf("details = %+v", i)
		}
	}
}

// The levels in Go and the table's constraints are the same.
func TestLevels(t *testing.T) {
	r := newRig(t)
	for _, level := range threats {
		r.ok(r.store(t.Context(), []Info{{Address: "a", Threat: level}}))
	}
	for _, level := range append([]string{""}, reputations...) {
		r.ok(r.store(t.Context(), []Info{{Address: "a", Threat: ThreatClean, Reputation: level}}))
	}
	if r.store(t.Context(), []Info{{Address: "a"}}) == nil ||
		r.store(t.Context(), []Info{{Address: "a", Threat: ThreatClean, Reputation: "x"}}) == nil {
		t.Error("an unknown level was stored")
	}
}

func TestLookup_limit(t *testing.T) {
	r := newRig(t)
	addrs := make([]string, 0, MaxAddresses+1)
	for i := range MaxAddresses + 1 {
		addrs = append(addrs, "203.0.113."+strconv.Itoa(i))
	}
	for _, bad := range [][]string{nil, addrs} {
		if _, _, err := r.LookupWithin(t.Context(), bad, freshFor); !errors.Is(err, ErrInvalid) {
			t.Errorf("%d addresses: %v", len(bad), err)
		}
	}
	r.wantCalls(0)
	if n := len(r.lookup(StatusReady, addrs[:MaxAddresses]...)); n != MaxAddresses {
		t.Errorf("%d details, want %d", n, MaxAddresses)
	}
	r.wantCalls(1)
}

var private = []string{
	"10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "100.127.255.255", "0.0.0.0",
	"224.0.0.1", "239.1.1.1", "255.255.255.255", "::", "::1", "fe80::1", "fc00::1", "fd12::1", "ff02::1",
	"::ffff:192.168.1.1", "2001:db8::1%eth0",
}

func TestPublic(t *testing.T) {
	for _, s := range private {
		if Public(netip.MustParseAddr(s)) {
			t.Errorf("%s counts as public", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "100.63.255.255", "100.128.0.1", "172.32.0.1", "2001:4860:4860::8888", "::ffff:8.8.8.8"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Errorf("%s does not count as public", s)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("no address counts as public")
	}
}

func TestLookup_onlyPublicLeaves(t *testing.T) {
	r := newRig(t)
	if got := r.lookup(StatusReady, append([]string{"", "nonsense", "8.8.8.0/24", "AS15169"}, private...)...); len(got) != 0 {
		t.Errorf("details = %+v", got)
	}
	r.wantCalls(0)
	r.lookup(StatusReady, "192.168.1.1", "8.8.8.8", "nonsense")
	if calls := r.gw.asked(); len(calls) != 1 || !slices.Equal(calls[0].queries, []string{"8.8.8.8"}) {
		t.Errorf("calls = %v", calls)
	}
}

func TestLookup_withoutKey(t *testing.T) {
	r := newRig(t)
	r.lookup(StatusReady, "8.8.8.8")
	r.ok(r.RemoveKey(t.Context()))
	r.state(State{Status: StatusOff})
	if got := r.lookup(StatusOff, "8.8.8.8", "8.8.4.4"); len(got) != 1 {
		t.Errorf("details = %+v, want what is cached", got)
	}
	r.wantCalls(1)
}

func TestLookup_stale(t *testing.T) {
	r := newRig(t)
	r.lookup(StatusReady, "203.0.113.1")
	r.now = t0.Add(time.Hour)
	r.lookup(StatusReady, "203.0.113.2")
	r.now = t0.Add(7*day + time.Minute)
	r.gw.set(reply(500, ""))
	if got := r.lookup(StatusFailing, "203.0.113.1", "203.0.113.2"); len(got) != 2 || !got[0].CheckedAt.Equal(t0) {
		t.Errorf("details = %+v, want the stale ones too", got)
	}
	r.gw.set(nil)
	if got := r.lookup(StatusReady, "203.0.113.1", "203.0.113.2"); len(got) != 2 || !got[0].CheckedAt.Equal(r.now) {
		t.Errorf("details = %+v, want new ones", got)
	}
	for _, c := range r.gw.asked()[2:] {
		if !slices.Equal(c.queries, []string{"203.0.113.1"}) {
			t.Errorf("asked for %v, want the stale one alone", c.queries)
		}
	}
	r.wantCalls(4)
}

func TestQuota(t *testing.T) {
	r := newRig(t)
	reset := t0.Add(10 * day)
	r.gw.set(reply(429, `{"error":"quota_exceeded","detail":{"reset_at":"`+reset.Format(time.RFC3339)+`"}}`,
		"Retry-After", "3600"))
	r.lookup(StatusQuota, "8.8.8.8")
	r.state(State{KeySet: true, Status: StatusQuota, QuotaResetAt: reset})
	r.gw.set(nil)
	r.now = reset.Add(-time.Second)
	r.lookup(StatusQuota, "8.8.8.8")
	r.wantCalls(1)

	r.now = reset
	r.state(State{KeySet: true, Status: StatusReady})
	if got := r.lookup(StatusReady, "8.8.8.8"); len(got) != 1 {
		t.Errorf("details = %+v", got)
	}
	r.wantCalls(2)
}

// Without a usable reset_at it must neither ask on and on nor stop for good.
func TestQuota_withoutReset(t *testing.T) {
	for header, wait := range map[string]time.Duration{"": quotaPause, "120": 2 * time.Minute, "999999999": time.Hour} {
		r := newRig(t)
		r.gw.set(reply(429, `{"error":"quota_exceeded","detail":{"reset_at":"soon"}}`, "Retry-After", header))
		r.lookup(StatusQuota, "8.8.8.8")
		r.state(State{KeySet: true, Status: StatusQuota, QuotaResetAt: t0.Add(wait)})
	}
}

func TestRateLimited(t *testing.T) {
	r := newRig(t)
	r.gw.set(reply(429, `{"error":"rate_limited"}`, "Retry-After", "30"))
	r.lookup(StatusReady, "8.8.8.8")
	r.gw.set(nil)
	r.now = t0.Add(29 * time.Second)
	if got := r.lookup(StatusReady, "8.8.8.8"); len(got) != 0 {
		t.Errorf("details = %+v", got)
	}
	r.wantCalls(1)
	r.now = t0.Add(30 * time.Second)
	if got := r.lookup(StatusReady, "8.8.8.8"); len(got) != 1 {
		t.Errorf("details = %+v", got)
	}
	r.wantCalls(2)
}

func TestKeyRefused(t *testing.T) {
	r := newRig(t)
	for i, code := range keyCodes {
		r.gw.set(reply(401, `{"error":"`+code+`"}`))
		r.lookup(StatusKeyRefused, "8.8.8.8")
		r.now = r.now.Add(100 * day)
		r.lookup(StatusKeyRefused, "8.8.8.8")
		r.wantCalls(i + 1)
		r.ok(r.SetKey(t.Context(), apiKey+strconv.Itoa(i)))
		r.state(State{KeySet: true, Status: StatusReady})
	}
	r.gw.set(nil)
	r.lookup(StatusReady, "8.8.8.8")
	if calls := r.gw.asked(); calls[len(calls)-1].auth != "Bearer "+apiKey+"3" {
		t.Errorf("asked with %q", calls[len(calls)-1].auth)
	}
}

func TestFailing(t *testing.T) {
	r := newRig(t)
	large := `{"results":[],"unmatched":[],"invalid":[],"x":"` + strings.Repeat("a", maxAnswer) + `"}`
	answers := []struct {
		name   string
		answer http.HandlerFunc
	}{
		{"502", reply(502, `{"error":"upstream_error"}`)},
		{"403 of something in between", reply(403, `<html>`)},
		{"no JSON", reply(200, `<html>`)},
		{"other JSON", reply(200, `{}`)},
		{"wrong type", reply(200, `{"results":"none"}`)},
		{"too large", reply(200, large)},
		{"an echo of the key", reply(400, `{"error":"`+apiKey+strings.Repeat("ä", 500)+`"}`)},
		{"no answer", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }},
	}
	for i, a := range answers {
		r.gw.set(a.answer)
		r.lookup(StatusFailing, "8.8.8.8")
		r.wantCalls(i + 1) // the next one tries again
		st, err := r.State(t.Context())
		r.ok(err)
		if st.LastError == "" || len(st.LastError) > maxErrorText+len("…") || strings.Contains(st.LastError, apiKey) {
			t.Errorf("%s: last error = %q", a.name, st.LastError)
		}
	}
	if n := r.rows(); n != 0 {
		t.Errorf("%d rows stored", n)
	}
	r.gw.set(nil)
	r.lookup(StatusReady, "8.8.8.8")
	r.state(State{KeySet: true, Status: StatusReady})
	if strings.Contains(r.log.String(), apiKey) {
		t.Error("the log holds the key")
	}
}

func TestRedirect(t *testing.T) {
	r := newRig(t)
	other := &fakeGateway{}
	srv := httptest.NewServer(other)
	defer srv.Close()
	r.gw.set(reply(http.StatusTemporaryRedirect, "", "Location", srv.URL+"/api/v1/whois"))
	r.lookup(StatusFailing, "8.8.8.8")
	r.wantCalls(1)
	if n := len(other.asked()); n != 0 {
		t.Error("the redirect was followed")
	}
}

func TestKey_stored(t *testing.T) {
	r := newRig(t)
	var value string
	r.ok(r.db.QueryRowContext(t.Context(), `SELECT value FROM setting WHERE key = 'addr_info_key'`).Scan(&value))
	if value == "" || strings.Contains(value, apiKey) {
		t.Errorf("stored key = %q", value)
	}
	for _, bad := range []string{"", " ", "a b", " a", "a\n", "a\x00", strings.Repeat("ä", 513), "\xff"} {
		if err := r.SetKey(t.Context(), bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("key %q: %v", bad, err)
		}
	}
	r.ok(r.SetKey(t.Context(), strings.Repeat("ä", 512)))

	r.opt.Key = bytes.Repeat([]byte{8}, 32)
	var err error
	r.Service, err = New(r.opt)
	r.ok(err)
	r.lookup(StatusKeyRefused, "8.8.8.8")
	r.wantCalls(0)
	r.ok(r.SetKey(t.Context(), apiKey))
	r.lookup(StatusReady, "8.8.8.8")
}

func TestNew_badKey(t *testing.T) {
	if _, err := New(Options{HTTP: http.DefaultClient, Key: []byte("short")}); err == nil {
		t.Error("a short key passed")
	}
}

// hold makes the gateway wait for release before it answers with answer.
func (g *fakeGateway) hold(answer http.HandlerFunc) (release chan struct{}) {
	release = make(chan struct{})
	g.set(func(w http.ResponseWriter, r *http.Request) {
		<-release
		answer(w, r)
	})
	return release
}

func TestLookup_oneAtATime(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		release := r.gw.hold(reply(200, string(clean([]string{"8.8.8.8"}))))
		done := make(chan int, 2)
		for range 2 {
			go func() {
				infos, _, err := r.LookupWithin(t.Context(), []string{"8.8.8.8"}, freshFor)
				if err != nil {
					t.Error(err)
				}
				done <- len(infos)
			}()
		}
		synctest.Wait() // one is at the gateway, the other waits for it
		r.wantCalls(1)
		close(release)
		for range 2 {
			if n := waittest.Recv(t, "a lookup", done); n != 1 {
				t.Errorf("%d details", n)
			}
		}
		r.wantCalls(1)
	})
}

// A refusal of the old key says nothing about the new one.
func TestSetKey_duringACall(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		release := r.gw.hold(reply(401, `{"error":"invalid_key"}`))
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.lookup(StatusReady, "8.8.8.8")
		}()
		synctest.Wait()
		r.wantCalls(1)
		r.ok(r.SetKey(t.Context(), "another"))
		close(release)
		waittest.Done(t, "the lookup", done)
		r.state(State{KeySet: true, Status: StatusReady})
	})
}

// The answer is billed, so it is kept even when nobody waits for it any more.
func TestLookup_callerGone(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		release := r.gw.hold(reply(200, string(clean([]string{"8.8.8.8"}))))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _, _ = r.LookupWithin(ctx, []string{"8.8.8.8"}, freshFor)
		}()
		synctest.Wait()
		cancel()
		close(release)
		waittest.Done(t, "the lookup", done)
		if got := r.lookup(StatusReady, "8.8.8.8"); len(got) != 1 {
			t.Errorf("details = %+v", got)
		}
		r.wantCalls(1)
	})
}

func TestLookup_timeout(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.gw.set(func(_ http.ResponseWriter, req *http.Request) { <-req.Context().Done() })
		r.lookup(StatusFailing, "8.8.8.8")
		r.state(State{KeySet: true, Status: StatusFailing, LastError: "the gateway did not answer in time"})
	})
}

func TestRun(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		add := func(addr string, age time.Duration) {
			t.Helper()
			_, err := r.db.ExecContext(t.Context(), `INSERT INTO addr_info (addr, checked_at, routed, threat)
				VALUES (?, ?, 0, 'clean')`, addr, time.Now().Add(-age).UnixMilli())
			r.ok(err)
		}
		exec := func(query string) {
			t.Helper()
			_, err := r.db.ExecContext(t.Context(), query)
			r.ok(err)
		}
		want := func(n int) {
			t.Helper()
			synctest.Wait()
			if got := r.rows(); got != n {
				t.Errorf("%d rows, want %d", got, n)
			}
		}
		add("old", 30*day+time.Second)
		add("a day left", 29*day+time.Second)
		add("two days left", 28*day+time.Second)
		add("new", 0)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.Run(ctx)
		}()
		want(3) // at the start

		exec(`ALTER TABLE addr_info RENAME TO away`)
		time.Sleep(day)
		synctest.Wait()
		if !strings.Contains(r.log.String(), "deleting old address details failed") {
			t.Error("the failure is not logged")
		}
		exec(`ALTER TABLE away RENAME TO addr_info`)
		want(3)
		time.Sleep(day)
		want(1)
		cancel()
		waittest.Done(t, "the end of Run", done)
	})
}

func TestLookupWithin(t *testing.T) {
	r := newRig(t)
	r.lookup(StatusReady, "8.8.8.8")
	r.now = t0.Add(day)
	r.lookup(StatusReady, "8.8.8.8")
	r.wantCalls(1)
	infos, _, err := r.LookupWithin(t.Context(), []string{"8.8.8.8"}, day-time.Hour)
	r.ok(err)
	r.wantCalls(2)
	if len(infos) != 1 || !infos[0].CheckedAt.Equal(r.now) {
		t.Errorf("a day later: %+v", infos)
	}
}

func TestKeyChanged(t *testing.T) {
	r := newRig(t)
	told := 0
	r.opt.KeyChanged = func() {
		told++
		_, err := r.State(t.Context()) // who is told may ask at once
		r.ok(err)
	}
	s, err := New(r.opt)
	r.ok(err)
	r.Service = s
	r.ok(r.SetKey(t.Context(), "another"))
	r.ok(r.RemoveKey(t.Context()))
	if r.SetKey(t.Context(), "") == nil || told != 2 {
		t.Errorf("told %d times, want 2", told)
	}
}

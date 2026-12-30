package dnsconf

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/store"
)

type fixture struct {
	*Conf
	t   *testing.T
	db  *sql.DB
	now time.Time
	log bytes.Buffer

	// What the callbacks got. No lock: the race detector sees one that runs beside itself.
	settings []Settings
	pauses   []time.Time
	rewrites [][]Rewrite
	ups      []string // the addresses last handed on

	probed   []string // the addresses asked
	probeErr error
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return on(t, st.DB)
}

// on returns a second Conf on a database, as after a restart. env is BACKEND_UPSTREAMS, one address when left out.
func on(t *testing.T, db *sql.DB, env ...string) *fixture {
	t.Helper()
	if env == nil {
		env = []string{"192.0.2.1"}
	}
	f := &fixture{t: t, db: db, now: time.Date(2026, 3, 1, 12, 0, 0, 123_456_789, time.UTC)}
	f.Conf = New(Options{
		DB: db, Log: slog.New(slog.NewTextHandler(&f.log, nil)), CacheSize: 4096,
		Now:        func() time.Time { return f.now },
		OnSettings: func(s Settings) { f.settings = append(f.settings, s) },
		OnPause:    func(until time.Time) { f.pauses = append(f.pauses, until) },
		OnRewrites: func(rs []Rewrite) { f.rewrites = append(f.rewrites, rs) },
		Upstreams:  parseAll(t, env...),
		Local:      []string{"home.arpa", "int.lab.test"},
		Probe: func(_ context.Context, u dnsproxy.Upstream) error {
			f.probed = append(f.probed, u.Address())
			return f.probeErr
		},
		OnUpstreams: func(us []dnsproxy.Upstream) {
			f.ups = nil
			for _, u := range us {
				f.ups = append(f.ups, u.Address())
			}
		},
	})
	return f
}

func parseAll(t *testing.T, addresses ...string) []dnsproxy.Upstream {
	t.Helper()
	var out []dnsproxy.Upstream
	for _, a := range addresses {
		u, err := dnsproxy.ParseUpstream(a)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, u)
	}
	return out
}

func (f *fixture) ok(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	_, err := f.db.ExecContext(f.t.Context(), query, args...)
	f.ok(err)
}

func (f *fixture) get() Settings {
	f.t.Helper()
	s, err := f.Settings(f.t.Context())
	f.ok(err)
	return s
}

func (f *fixture) pause() time.Time {
	f.t.Helper()
	until, err := f.Pause(f.t.Context())
	f.ok(err)
	return until
}

func (f *fixture) add(domain, answer string) Rewrite {
	f.t.Helper()
	r, err := f.AddRewrite(f.t.Context(), domain, answer)
	f.ok(err)
	return r
}

func (f *fixture) list() []Rewrite {
	f.t.Helper()
	rs, err := f.Rewrites(f.t.Context())
	f.ok(err)
	return rs
}

func same(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func defaults() Settings {
	return Settings{
		RateLimit: 50, CacheSize: 4096, CacheMaxTTL: 24 * time.Hour, CacheOptimistic: true,
		KeepQueries: 30 * day, KeepHistory: 90 * day,
	}
}

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestStart_emptyDatabase(t *testing.T) {
	f := newFixture(t)
	f.ok(f.Start(t.Context()))
	same(t, f.settings, []Settings{defaults()})
	same(t, f.pauses, []time.Time{{}})
	same(t, f.rewrites, [][]Rewrite{{}})
	if f.log.Len() > 0 {
		t.Fatalf("logged %s", f.log.String())
	}
}

func TestNoCallbacks(t *testing.T) {
	f := newFixture(t)
	c := New(Options{DB: f.db, Log: slog.New(slog.DiscardHandler), Upstreams: parseAll(t, "192.0.2.1", "192.0.2.2")})
	f.ok(c.Start(t.Context()))
	f.ok(c.SetSettings(t.Context(), defaults()))
	until, err := c.SetPause(t.Context(), 60)
	f.ok(err)
	if until.IsZero() {
		t.Fatal("no end of the pause")
	}
	f.ok(c.Resume(t.Context()))
	_, err = c.AddRewrite(t.Context(), "a.example", "192.0.2.1")
	f.ok(err)
	f.ok(c.RemoveUpstream(t.Context(), 1))
}

func TestSetSettings_roundTrip(t *testing.T) {
	f := newFixture(t)
	s := Settings{
		RateLimit:       7,
		RateLimitExempt: prefixes("192.168.1.9/24", "::ffff:10.0.0.1/128", "fd00::1/8", "192.168.1.0/24"),
		CacheSize:       12, CacheMinTTL: 90 * time.Second, CacheMaxTTL: 2 * time.Hour,
		KeepQueries: 3 * day, KeepHistory: 15 * day, RebindProtection: true,
	}
	want := s
	want.RateLimitExempt = prefixes("192.168.1.0/24", "10.0.0.1/32", "fd00::/8")

	ctx, cancel := context.WithCancel(t.Context())
	cancel() // a caller that went away changes nothing about it
	f.ok(f.SetSettings(ctx, s))
	same(t, f.settings, []Settings{want})
	same(t, f.get(), want)

	again := on(t, f.db)
	f.ok(again.Start(t.Context()))
	same(t, again.settings, []Settings{want})

	f.ok(f.SetSettings(t.Context(), defaults()))
	same(t, f.get(), defaults())
}

func TestSetSettings_ranges(t *testing.T) {
	f := newFixture(t)
	many := func(n int) []netip.Prefix {
		var out []netip.Prefix
		for i := range n {
			out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), 32))
		}
		return out
	}
	for name, c := range map[string]struct {
		set  func(*Settings)
		fine bool
	}{
		"rate limit lowest":     {func(s *Settings) { s.RateLimit = 0 }, true},
		"rate limit highest":    {func(s *Settings) { s.RateLimit = 10_000 }, true},
		"rate limit below":      {func(s *Settings) { s.RateLimit = -1 }, false},
		"rate limit above":      {func(s *Settings) { s.RateLimit = 10_001 }, false},
		"exemptions most":       {func(s *Settings) { s.RateLimitExempt = many(64) }, true},
		"exemptions too many":   {func(s *Settings) { s.RateLimitExempt = many(65) }, false},
		"exemption invalid":     {func(s *Settings) { s.RateLimitExempt = make([]netip.Prefix, 1) }, false},
		"cache size lowest":     {func(s *Settings) { s.CacheSize = 0 }, true},
		"cache size highest":    {func(s *Settings) { s.CacheSize = 1_000_000 }, true},
		"cache size below":      {func(s *Settings) { s.CacheSize = -1 }, false},
		"cache size above":      {func(s *Settings) { s.CacheSize = 1_000_001 }, false},
		"min TTL highest":       {func(s *Settings) { s.CacheMinTTL = time.Hour }, true},
		"min TTL below":         {func(s *Settings) { s.CacheMinTTL = -time.Second }, false},
		"min TTL above":         {func(s *Settings) { s.CacheMinTTL = time.Hour + time.Second }, false},
		"min TTL broken second": {func(s *Settings) { s.CacheMinTTL = 1500 * time.Millisecond }, false},
		"max TTL lowest":        {func(s *Settings) { s.CacheMaxTTL = time.Minute }, true},
		"max TTL highest":       {func(s *Settings) { s.CacheMaxTTL = 7 * day }, true},
		"max TTL below":         {func(s *Settings) { s.CacheMaxTTL = 59 * time.Second }, false},
		"max TTL above":         {func(s *Settings) { s.CacheMaxTTL = 7*day + time.Second }, false},
		"max TTL broken second": {func(s *Settings) { s.CacheMaxTTL = time.Hour + 1 }, false},
		"min TTL is max TTL":    {func(s *Settings) { s.CacheMinTTL, s.CacheMaxTTL = time.Minute, time.Minute }, true},
		"min TTL over max TTL":  {func(s *Settings) { s.CacheMinTTL, s.CacheMaxTTL = 2*time.Minute, time.Minute }, false},
		"queries lowest":        {func(s *Settings) { s.KeepQueries = day }, true},
		"queries highest":       {func(s *Settings) { s.KeepQueries = 365 * day }, true},
		"queries below":         {func(s *Settings) { s.KeepQueries = 0 }, false},
		"queries above":         {func(s *Settings) { s.KeepQueries = 366 * day }, false},
		"queries broken day":    {func(s *Settings) { s.KeepQueries = 36 * time.Hour }, false},
		"history lowest":        {func(s *Settings) { s.KeepHistory = 14 * day }, true},
		"history highest":       {func(s *Settings) { s.KeepHistory = 730 * day }, true},
		"history below":         {func(s *Settings) { s.KeepHistory = 13 * day }, false},
		"history above":         {func(s *Settings) { s.KeepHistory = 731 * day }, false},
		"history broken day":    {func(s *Settings) { s.KeepHistory = 20*day + time.Hour }, false},
	} {
		t.Run(name, func(t *testing.T) {
			f.ok(f.SetSettings(t.Context(), defaults()))
			f.settings = nil
			s := defaults()
			c.set(&s)
			err := f.SetSettings(t.Context(), s)
			if c.fine {
				f.ok(err)
				same(t, f.settings, []Settings{s})
				same(t, f.get(), s)
				return
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v", err)
			}
			same(t, len(f.settings), 0)
			same(t, f.get(), defaults())
		})
	}
}

func TestSettings_unreadableValueIsDefault(t *testing.T) {
	f := newFixture(t)
	for key, value := range map[string]string{
		"rate_limit": "many", "rate_limit_exempt": "10.0.0.0/8,router", "cache_size": "-4", "cache_min_ttl": "1m",
		"cache_max_ttl": "", "cache_optimistic": "perhaps", "keep_queries_days": "9999", "keep_history_days": "13",
	} {
		t.Run(key, func(t *testing.T) {
			f.exec(`DELETE FROM setting`)
			f.exec(`INSERT INTO setting (key, value) VALUES (?, ?)`, key, value)
			f.log.Reset()
			same(t, f.get(), defaults())
			if !strings.Contains(f.log.String(), "level=WARN") || !strings.Contains(f.log.String(), "key="+key+" ") {
				t.Fatalf("logged %q", f.log.String())
			}
		})
	}
}

func TestSettings_storedMinimumAboveMaximum(t *testing.T) {
	f := newFixture(t)
	f.exec(`INSERT INTO setting (key, value) VALUES ('cache_min_ttl', '600'), ('cache_max_ttl', '60')`)
	want := defaults()
	want.CacheMaxTTL = time.Minute
	same(t, f.get(), want)
}

func TestPause(t *testing.T) {
	f := newFixture(t)
	for _, minutes := range []int{5, 30, 60, 1440} {
		f.pauses = nil
		until, err := f.SetPause(t.Context(), minutes)
		f.ok(err)
		same(t, until.UnixMilli(), f.now.Add(time.Duration(minutes)*time.Minute).UnixMilli())
		same(t, f.pauses, []time.Time{until})
		same(t, f.pause(), until)
	}

	f.pauses = nil
	for _, minutes := range []int{-5, 0, 1, 6, 1441} {
		if _, err := f.SetPause(t.Context(), minutes); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%d minutes: got %v", minutes, err)
		}
	}
	same(t, len(f.pauses), 0)
	if f.pause().IsZero() {
		t.Fatal("a refused pause ended the one there was")
	}

	f.ok(f.Resume(t.Context()))
	same(t, f.pauses, []time.Time{{}})
	same(t, f.pause(), time.Time{})
}

func TestPause_restart(t *testing.T) {
	f := newFixture(t)
	until, err := f.SetPause(t.Context(), 30)
	f.ok(err)

	during := on(t, f.db)
	during.now = until.Add(-time.Millisecond)
	f.ok(during.Start(t.Context()))
	same(t, during.pauses, []time.Time{until})

	after := on(t, f.db)
	after.now = until
	f.ok(after.Start(t.Context()))
	same(t, after.pauses, []time.Time{{}})
	same(t, after.pause(), time.Time{})
}

func TestPause_unreadable(t *testing.T) {
	f := newFixture(t)
	f.exec(`INSERT INTO setting (key, value) VALUES ('pause_until', 'later')`)
	same(t, f.pause(), time.Time{})
	if !strings.Contains(f.log.String(), "key=pause_until") {
		t.Fatalf("logged %q", f.log.String())
	}
}

func TestParseExempt(t *testing.T) {
	got, err := ParseExempt([]string{
		"192.168.1.7", " 192.168.1.9/24 ", "fd00::/8", "fd00::1", "::ffff:10.0.0.1", "::ffff:10.0.0.9/120",
	})
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, prefixes("192.168.1.7/32", "192.168.1.0/24", "fd00::/8", "fd00::1/128", "10.0.0.1/32", "10.0.0.0/24"))

	if got, err := ParseExempt(nil); err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", "router", "192.168.1", "192.168.1.0/33", "fe80::1%eth0", "10.0.0.1,10.0.0.2"} {
		_, err := ParseExempt([]string{"10.0.0.1", bad})
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), fmt.Sprintf("%q", bad)) {
			t.Fatalf("%q: got %v", bad, err)
		}
	}
}

func TestAddRewrite_forms(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct{ domain, answer, wantDomain, wantAnswer string }{
		{" NAS.Home.Example. ", " 192.0.2.1 ", "nas.home.example", "192.0.2.1"},
		{"*.Home.Example", "2001:DB8:0::1", "*.home.example", "2001:db8::1"},
		{"mapped.example", "::ffff:192.0.2.7", "mapped.example", "192.0.2.7"},
		{"nas", "Host.Example.", "nas", "host.example"},
		{"*.a.example", "a.example", "*.a.example", "a.example"},
		{"1.2.digits.example", "4.nas3", "1.2.digits.example", "4.nas3"},
	} {
		r := f.add(c.domain, c.answer)
		if r.ID == 0 {
			t.Fatal("no id")
		}
		same(t, r, Rewrite{ID: r.ID, Domain: c.wantDomain, Answer: c.wantAnswer})
		if !slices.Contains(f.list(), r) {
			t.Fatalf("%+v is not stored", r)
		}
	}
}

func TestAddRewrite_refused(t *testing.T) {
	f := newFixture(t)
	f.add("addr.example", "192.0.2.1")
	f.add("name.example", "host.example")
	before := f.list()
	f.rewrites = nil
	for _, c := range []struct {
		domain, answer string
		want           error
	}{
		{"", "192.0.2.1", ErrInvalid},
		{"*.", "192.0.2.1", ErrInvalid},
		{"*", "192.0.2.1", ErrInvalid},
		{"a.*.example", "192.0.2.1", ErrInvalid},
		{"*.*.example", "192.0.2.1", ErrInvalid},
		{"a b.example", "192.0.2.1", ErrInvalid},
		{"a.example", "", ErrInvalid},
		{"a.example", "192.168.1.400", ErrInvalid}, // mistyped addresses
		{"a.example", "192.168.1", ErrInvalid},
		{"a.example", "42", ErrInvalid},
		{"192.168.1.7", "192.0.2.1", ErrInvalid},
		{"*.168.192", "192.0.2.1", ErrInvalid},
		{"a.example", "*.example", ErrInvalid},
		{"a.example", "0.0.0.0", ErrInvalid},
		{"a.example", "::", ErrInvalid},
		{"a.example", "::ffff:0.0.0.0", ErrInvalid},
		{"a.example", "fe80::1%eth0", ErrInvalid},
		{"a.example", "A.example.", ErrInvalid},         // itself
		{"addr.example", "host.example", ErrInvalid},    // a name beside an address
		{"name.example", "192.0.2.1", ErrInvalid},       // an address beside a name
		{"name.example", "other.example", ErrInvalid},   // a second name
		{"Addr.example", "::ffff:192.0.2.1", ErrExists}, // the same once normalized
		{"name.example", "HOST.example", ErrExists},
	} {
		if _, err := f.AddRewrite(t.Context(), c.domain, c.answer); !errors.Is(err, c.want) {
			t.Errorf("%q to %q: got %v, want %v", c.domain, c.answer, err, c.want)
		}
	}
	same(t, len(f.rewrites), 0)
	same(t, f.list(), before)
}

func TestAddRewrite_limit(t *testing.T) {
	f := newFixture(t)
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 999)
		INSERT INTO rewrite (domain, answer) SELECT 'h' || i || '.example', '192.0.2.1' FROM n`)
	f.add("last.example", "192.0.2.1")
	if _, err := f.AddRewrite(t.Context(), "more.example", "192.0.2.1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	same(t, len(f.list()), 1000)
}

func TestRewrites_sortedAndRemoved(t *testing.T) {
	f := newFixture(t)
	b := f.add("b.example", "192.0.2.1")
	a2 := f.add("a.example", "2001:db8::1")
	a1 := f.add("a.example", "192.0.2.2")
	same(t, f.rewrites, [][]Rewrite{{b}, {a2, b}, {a1, a2, b}})
	same(t, f.list(), []Rewrite{a1, a2, b})

	f.rewrites = nil
	f.ok(f.RemoveRewrite(t.Context(), a2.ID))
	same(t, f.rewrites, [][]Rewrite{{a1, b}})
	if err := f.RemoveRewrite(t.Context(), a2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	same(t, len(f.rewrites), 1)

	again := on(t, f.db)
	f.ok(again.Start(t.Context()))
	same(t, again.rewrites, [][]Rewrite{{a1, b}})
}

func TestChanges_oneAtATime(t *testing.T) {
	f := newFixture(t)
	const n = 8
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if _, err := f.AddRewrite(t.Context(), fmt.Sprintf("h%d.example", i), "192.0.2.1"); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			s := defaults()
			s.RateLimit = i
			if err := f.SetSettings(t.Context(), s); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	same(t, len(f.rewrites), n)
	same(t, f.rewrites[n-1], f.list())
	same(t, len(f.settings), n)
	same(t, f.settings[n-1], f.get())
}

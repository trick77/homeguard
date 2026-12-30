package dnsconf

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"
)

func (f *fixture) backup() Backup {
	f.t.Helper()
	tx, err := f.db.BeginTx(f.t.Context(), nil)
	f.ok(err)
	defer func() { _ = tx.Rollback() }()
	b, err := f.Backup(f.t.Context(), tx, f.get())
	f.ok(err)
	return b
}

func (f *fixture) restore(b Backup) {
	f.t.Helper()
	c, err := CheckBackup(b)
	f.ok(err)
	tx, err := f.db.BeginTx(f.t.Context(), nil)
	f.ok(err)
	defer func() { _ = tx.Rollback() }()
	f.ok(f.RestoreTx(f.t.Context(), tx, c))
	f.ok(tx.Commit())
	f.ok(f.AfterRestore(f.t.Context()))
}

// No setting has its default or the value of another here, so one that is left out or mixed up shows.
func TestRestore_settings(t *testing.T) {
	want := Settings{
		RateLimit: 1, RateLimitExempt: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("fd00::/8")},
		CacheSize: 2, CacheMinTTL: 3 * time.Second, CacheMaxTTL: 64 * time.Second, CacheOptimistic: false,
		KeepQueries: 5 * day, KeepHistory: 16 * day, RebindProtection: true,
	}
	from, to := newFixture(t), newFixture(t)
	f := reflect.ValueOf(want)
	for i := range f.NumField() {
		if reflect.DeepEqual(f.Field(i).Interface(), reflect.ValueOf(from.defaults()).Field(i).Interface()) {
			t.Fatalf("%s has its default", f.Type().Field(i).Name)
		}
	}
	from.ok(from.SetSettings(t.Context(), want))
	to.ok(to.Start(t.Context()))
	from.ok(from.Start(t.Context()))
	to.restore(from.backup())
	if got := to.get(); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(to.settings[len(to.settings)-1], want) {
		t.Errorf("stored %+v, handed on %+v, want %+v", got, to.settings, want)
	}
}

func TestRestore_replacesAndKeepsIDs(t *testing.T) {
	f := newFixture(t)
	f.ok(f.Start(t.Context()))
	_, err := f.SetPause(t.Context(), 5)
	f.ok(err)
	kept, err := f.AddRewrite(t.Context(), "nas.example", "192.0.2.10")
	f.ok(err)
	_, err = f.AddRewrite(t.Context(), "gone.example", "192.0.2.11")
	f.ok(err)
	u, err := f.AddUpstream(t.Context(), "tls://192.0.2.3")
	f.ok(err)
	f.probed = nil

	b := f.backup()
	b.Rewrites = []RewriteBackup{{"a.example", "nas.example"}, {"nas.example", "192.0.2.10"}}
	b.Upstreams = []string{"192.0.2.9:53", "tls://192.0.2.3:853"}
	f.restore(b)
	if got := f.backup(); !reflect.DeepEqual(got, b) {
		t.Errorf("backup = %+v, want %+v", got, b)
	}
	rs := f.rewrites[len(f.rewrites)-1]
	if len(rs) != 2 || rs[1] != kept {
		t.Errorf("rewrites handed on = %+v", rs)
	}
	us, err := f.Upstreams(t.Context())
	f.ok(err)
	if us[1].ID != u.ID || !slices.Equal(f.ups, b.Upstreams) {
		t.Errorf("upstreams = %+v, handed on %q", us, f.ups)
	}
	if f.probed != nil {
		t.Errorf("asked %q", f.probed)
	}
	if until := f.pauses[len(f.pauses)-1]; until.IsZero() {
		t.Error("the restore ended the pause")
	}
}

// The environment may seed more upstreams than the UI adds.
func TestRestore_manyUpstreams(t *testing.T) {
	env := []string{
		"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53", "192.0.2.4:53", "192.0.2.5:53", "192.0.2.6:53", "192.0.2.7:53",
		"192.0.2.8:53", "192.0.2.9:53",
	}
	f := on(t, newFixture(t).db, env...)
	f.ok(f.Start(t.Context()))
	f.restore(f.backup())
	if !slices.Equal(f.ups, env) {
		t.Errorf("upstreams = %q", f.ups)
	}
}

package dnsconf

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/homeguard/internal/dnsproxy"
)

// Backup is what a backup holds of the DNS side. A nil slice or pointer is a part that is missing in the file, which is
// a fault: taken for an empty one it would delete or reset what is there.
type Backup struct {
	Settings  *SettingsBackup `json:"settings"`
	Rewrites  []RewriteBackup `json:"rewrites"`  // by domain, then answer
	Upstreams []string        `json:"upstreams"` // full addresses in the order they are asked
	// Decoys and HiddenNames are sorted. The parts that may be missing, for none: older files do not have them.
	Decoys      []string `json:"decoys,omitempty"`
	HiddenNames []string `json:"hiddenNames,omitempty"`
}

// SettingsBackup is Settings in the units they are stored in.
type SettingsBackup struct {
	RateLimit       *int     `json:"rateLimit"`
	RateLimitExempt []string `json:"rateLimitExempt"`
	CacheSize       *int     `json:"cacheSize"`
	CacheMinTTL     *int     `json:"cacheMinTtl"` // seconds
	CacheMaxTTL     *int     `json:"cacheMaxTtl"` // seconds
	CacheOptimistic *bool    `json:"cacheOptimistic"`
	KeepQueriesDays *int     `json:"keepQueriesDays"`
	KeepHistoryDays *int     `json:"keepHistoryDays"`
	// RebindProtection may be missing, for off: older files do not have it.
	RebindProtection bool `json:"rebindProtection,omitempty"`
}

// RewriteBackup is one rewrite.
type RewriteBackup struct {
	Domain string `json:"domain"`
	Answer string `json:"answer"`
}

// Backup reads the rewrites, the decoy and the hidden names and the upstreams in tx; s are the Settings, which nothing else in a backup
// refers to.
func (c *Conf) Backup(ctx context.Context, tx *sql.Tx, s Settings) (Backup, error) {
	rewrites, err := readRewrites(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	decoys, err := readDecoys(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	hidden, err := readHidden(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	upstreams, err := readUpstreams(ctx, tx)
	if err != nil {
		return Backup{}, err
	}
	b := Backup{
		Settings: &SettingsBackup{
			RateLimit: &s.RateLimit, RateLimitExempt: exemptTexts(s), CacheSize: &s.CacheSize,
			CacheMinTTL: new(int(s.CacheMinTTL / time.Second)), CacheMaxTTL: new(int(s.CacheMaxTTL / time.Second)),
			CacheOptimistic: &s.CacheOptimistic,
			KeepQueriesDays: new(int(s.KeepQueries / day)), KeepHistoryDays: new(int(s.KeepHistory / day)),
			RebindProtection: s.RebindProtection,
		},
		Rewrites:  make([]RewriteBackup, 0, len(rewrites)),
		Upstreams: make([]string, 0, len(upstreams)),
	}
	for _, r := range rewrites {
		b.Rewrites = append(b.Rewrites, RewriteBackup{Domain: r.Domain, Answer: r.Answer})
	}
	for _, u := range upstreams {
		b.Upstreams = append(b.Upstreams, u.Address())
	}
	if len(decoys) > 0 {
		b.Decoys = names(decoys)
	}
	if len(hidden) > 0 { // nil for none, as it is read back
		b.HiddenNames = hidden
	}
	return b, nil
}

func exemptTexts(s Settings) []string {
	out := make([]string, 0, len(s.RateLimitExempt))
	for _, p := range s.RateLimitExempt {
		out = append(out, p.String())
	}
	return out
}

// CheckedBackup is a Backup that can be restored, in the form it is stored in.
type CheckedBackup struct {
	settings  Settings
	rewrites  []Rewrite
	decoys    []string
	hidden    []string
	upstreams []Upstream
}

// CheckBackup applies the rules the settings, a new rewrite, a new decoy name and a new upstream have to follow, but
// asks no upstream: a restore has to work without internet. Nor does it ask whether devices use a decoy name: they may
// have since the backup. Its error names the entry and never quotes an upstream's address.
func CheckBackup(b Backup) (CheckedBackup, error) {
	var c CheckedBackup
	if b.Settings == nil || b.Rewrites == nil || b.Upstreams == nil {
		return c, fmt.Errorf("dns: %w: settings, rewrites and upstreams are all needed", ErrInvalid)
	}
	var err error
	if c.settings, err = b.Settings.parse(); err != nil {
		return c, fmt.Errorf("dns settings: %w", err)
	}
	for i, r := range b.Rewrites {
		rw, err := parseRewrite(r.Domain, r.Answer)
		if err == nil {
			err = fits(rw, c.rewrites)
		}
		if errors.Is(err, ErrExists) {
			err = fmt.Errorf("%w: it is there twice", ErrInvalid)
		}
		if err != nil {
			return c, fmt.Errorf("rewrite %d %.80q: %w", i+1, r.Domain, err)
		}
		c.rewrites = append(c.rewrites, rw)
	}
	for i, d := range b.Decoys {
		name, err := parseDecoy(d)
		if err == nil {
			err = decoyFits(name, c.decoys)
		}
		if err == nil {
			err = notRewritten(name, c.rewrites)
		}
		if err != nil {
			return c, fmt.Errorf("decoy name %d %.80q: %w", i+1, d, err)
		}
		c.decoys = append(c.decoys, name)
	}
	for i, name := range b.HiddenNames {
		if c.hidden, err = withHidden(c.hidden, name); err != nil {
			return c, fmt.Errorf("hidden name %d %.80q: %w", i+1, name, err)
		}
	}
	if len(b.Upstreams) == 0 {
		return c, fmt.Errorf("upstreams: %w: at least one is needed", ErrInvalid)
	}
	for i, address := range b.Upstreams {
		// Not held against maxUpstreams: the environment may have seeded more, and their backup has to come back.
		u, err := dnsproxy.ParseUpstream(strings.TrimSpace(address))
		if err != nil {
			return c, fmt.Errorf("upstream %d: %w: %w", i+1, ErrInvalid, err)
		}
		if slices.ContainsFunc(c.upstreams, func(h Upstream) bool { return h.Address() == u.Address() }) {
			return c, fmt.Errorf("upstream %d: %w: it is there twice", i+1, ErrInvalid)
		}
		c.upstreams = append(c.upstreams, Upstream{Upstream: u})
	}
	return c, nil
}

func (b SettingsBackup) parse() (Settings, error) {
	if b.RateLimit == nil || b.RateLimitExempt == nil || b.CacheSize == nil || b.CacheMinTTL == nil ||
		b.CacheMaxTTL == nil || b.CacheOptimistic == nil || b.KeepQueriesDays == nil || b.KeepHistoryDays == nil {
		return Settings{}, fmt.Errorf("%w: rateLimit, rateLimitExempt, cacheSize, cacheMinTtl, cacheMaxTtl, "+
			"cacheOptimistic, keepQueriesDays and keepHistoryDays are all needed", ErrInvalid)
	}
	// Before they become durations, where a number too large wraps around and could pass for a good one.
	if err := cmp.Or(cacheMinTTL.check(*b.CacheMinTTL), cacheMaxTTL.check(*b.CacheMaxTTL),
		keepQueries.check(*b.KeepQueriesDays), keepHistory.check(*b.KeepHistoryDays)); err != nil {
		return Settings{}, err
	}
	exempt, err := ParseExempt(b.RateLimitExempt)
	if err != nil {
		return Settings{}, err
	}
	return Settings{
		RateLimit: *b.RateLimit, RateLimitExempt: exempt, CacheSize: *b.CacheSize,
		CacheMinTTL: time.Duration(*b.CacheMinTTL) * time.Second, CacheMaxTTL: time.Duration(*b.CacheMaxTTL) * time.Second,
		CacheOptimistic: *b.CacheOptimistic,
		KeepQueries:     time.Duration(*b.KeepQueriesDays) * day, KeepHistory: time.Duration(*b.KeepHistoryDays) * day,
		RebindProtection: b.RebindProtection,
	}.normalized()
}

// RestoreTx makes the settings, the rewrites, the decoy names and the upstreams what b says; what is there already keeps
// its id. Nothing in memory follows before AfterRestore. ErrInvalid for a decoy name that is or covers a local domain:
// CheckBackup does not know those, and the file may come from another network.
func (c *Conf) RestoreTx(ctx context.Context, tx *sql.Tx, b CheckedBackup) error {
	for _, d := range b.decoys {
		if err := notLocal(d, c.opt.Local); err != nil {
			return fmt.Errorf("decoy name %.80q: %w", d, err)
		}
	}
	for _, restore := range []func(context.Context, *sql.Tx) error{
		b.restoreSettings, b.restoreRewrites,
		func(ctx context.Context, tx *sql.Tx) error { return b.restoreDecoys(ctx, tx, c.opt.Now()) },
		func(ctx context.Context, tx *sql.Tx) error { return storeHidden(ctx, tx, b.hidden) },
		b.restoreUpstreams,
	} {
		if err := restore(ctx, tx); err != nil {
			return fmt.Errorf("restore DNS: %w", err)
		}
	}
	return nil
}

// restoreSettings writes the keys SetSettings does.
func (b CheckedBackup) restoreSettings(ctx context.Context, tx *sql.Tx) error {
	s := b.settings
	for _, kv := range [][2]string{
		{rateLimit.key, strconv.Itoa(s.RateLimit)},
		{keyRateLimitExempt, strings.Join(exemptTexts(s), ",")},
		{cacheSize.key, strconv.Itoa(s.CacheSize)},
		{cacheMinTTL.key, strconv.Itoa(int(s.CacheMinTTL / time.Second))},
		{cacheMaxTTL.key, strconv.Itoa(int(s.CacheMaxTTL / time.Second))},
		{keyCacheOptimistic, strconv.FormatBool(s.CacheOptimistic)},
		{keepQueries.key, strconv.Itoa(int(s.KeepQueries / day))},
		{keepHistory.key, strconv.Itoa(int(s.KeepHistory / day))},
		{keyRebind, strconv.FormatBool(s.RebindProtection)},
	} {
		if err := setSetting(ctx, tx, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

func (b CheckedBackup) restoreRewrites(ctx context.Context, tx *sql.Tx) error {
	have, err := readRewrites(ctx, tx)
	if err != nil {
		return err
	}
	same := func(x Rewrite) func(Rewrite) bool {
		return func(y Rewrite) bool { return x.Domain == y.Domain && x.Answer == y.Answer }
	}
	for _, h := range have {
		if slices.ContainsFunc(b.rewrites, same(h)) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rewrite WHERE id = ?`, h.ID); err != nil {
			return err
		}
	}
	for _, r := range b.rewrites {
		if _, err := tx.ExecContext(ctx, `INSERT INTO rewrite (domain, answer) VALUES (?, ?)
			ON CONFLICT (domain, answer) DO NOTHING`, r.Domain, r.Answer); err != nil {
			return err
		}
	}
	return nil
}

func (b CheckedBackup) restoreUpstreams(ctx context.Context, tx *sql.Tx) error {
	for i, u := range b.upstreams {
		if _, err := tx.ExecContext(ctx, `INSERT INTO upstream (position, address) VALUES (?, ?)
			ON CONFLICT (address) DO UPDATE SET position = excluded.position`, i, u.Address()); err != nil {
			return err
		}
	}
	have, err := readUpstreams(ctx, tx)
	if err != nil {
		return err
	}
	for _, h := range have {
		if slices.ContainsFunc(b.upstreams, func(u Upstream) bool { return u.Address() == h.Address() }) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM upstream WHERE id = ?`, h.ID); err != nil {
			return err
		}
	}
	return nil
}

// AfterRestore hands the restored state on once the transaction of RestoreTx is committed. That is what Start does; its
// seed stays out, there are upstreams.
func (c *Conf) AfterRestore(ctx context.Context) error { return c.Start(ctx) }

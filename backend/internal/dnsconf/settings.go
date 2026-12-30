package dnsconf

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	day       = 24 * time.Hour
	maxExempt = 64

	keyRateLimitExempt = "rate_limit_exempt" // comma-separated prefixes
	keyCacheOptimistic = "cache_optimistic"
	keyRebind          = "rebind_protection"
)

// number is a setting stored as a whole number.
type number struct {
	key    string // of the table setting
	label  string // in an error
	lo, hi int
}

var (
	rateLimit   = number{"rate_limit", "the rate limit", 0, 10_000}
	cacheSize   = number{"cache_size", "the cache size", 0, 1_000_000}
	cacheMinTTL = number{"cache_min_ttl", "the cache's minimum TTL in whole seconds", 0, 3600}
	cacheMaxTTL = number{"cache_max_ttl", "the cache's maximum TTL in whole seconds", 60, 7 * 24 * 3600}
	keepQueries = number{"keep_queries_days", "the query log's retention in whole days", 1, 365}
	// Two weeks at least: the weekly summary reads the hourly counters of the whole past week, and one missed on Monday is
	// made up as late as Sunday.
	keepHistory = number{"keep_history_days", "the history's retention in whole days", 14, 730}
)

func (n number) invalid() error {
	return fmt.Errorf("%w: %s is %d to %d", ErrInvalid, n.label, n.lo, n.hi)
}

func (n number) check(v int) error {
	if v < n.lo || v > n.hi {
		return n.invalid()
	}
	return nil
}

func (n number) checkDuration(d, unit time.Duration) error {
	if d%unit != 0 {
		return n.invalid()
	}
	return n.check(int(d / unit))
}

// Settings is what the owner sets for the DNS side.
type Settings struct {
	RateLimit       int            // queries per second and client, 0 for none
	RateLimitExempt []netip.Prefix // never limited
	CacheSize       int            // entries, 0 for no cache
	CacheMinTTL     time.Duration
	CacheMaxTTL     time.Duration
	CacheOptimistic bool
	KeepQueries     time.Duration // of the query log, whole days
	KeepHistory     time.Duration // of hourly counters and closed signals, whole days
	// RebindProtection refuses public names that lead into the home network. Off unless the owner switches it on: a home
	// may have public names of its own for addresses inside.
	RebindProtection bool
}

func (c *Conf) defaults() Settings {
	return Settings{
		// Room for a laptop waking up or a browser restoring its tabs: every drop means "Detection is limited".
		RateLimit: 50, CacheSize: c.opt.CacheSize, CacheMaxTTL: day, CacheOptimistic: true,
		KeepQueries: 30 * day, KeepHistory: 90 * day,
	}
}

// normalized returns s as it is stored, ErrInvalid for a value out of range.
func (s Settings) normalized() (Settings, error) {
	for _, err := range []error{
		rateLimit.check(s.RateLimit),
		cacheSize.check(s.CacheSize),
		cacheMinTTL.checkDuration(s.CacheMinTTL, time.Second),
		cacheMaxTTL.checkDuration(s.CacheMaxTTL, time.Second),
		keepQueries.checkDuration(s.KeepQueries, day),
		keepHistory.checkDuration(s.KeepHistory, day),
	} {
		if err != nil {
			return s, err
		}
	}
	if s.CacheMinTTL > s.CacheMaxTTL {
		return s, fmt.Errorf("%w: the cache's minimum TTL is above its maximum", ErrInvalid)
	}
	if len(s.RateLimitExempt) > maxExempt {
		return s, fmt.Errorf("%w: at most %d exemptions from the rate limit", ErrInvalid, maxExempt)
	}
	var exempt []netip.Prefix
	for _, p := range s.RateLimitExempt {
		if !p.IsValid() {
			return s, fmt.Errorf("%w: an exemption from the rate limit is no network", ErrInvalid)
		}
		if p = canonical(p); !slices.Contains(exempt, p) {
			exempt = append(exempt, p)
		}
	}
	s.RateLimitExempt = exempt
	return s, nil
}

// canonical is p without host bits, an IPv4 network where p is one mapped into IPv6.
func canonical(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// ParseExempt reads addresses or networks ("192.168.1.7", "192.168.1.0/24", "fd00::/8") as the API takes them.
// ErrInvalid names the entry that is neither.
func ParseExempt(entries []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, e := range entries {
		s := strings.TrimSpace(e)
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%w: %q is not an address or a network", ErrInvalid, e)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, canonical(p))
	}
	return out, nil
}

// Settings returns the stored settings, the default for each one never set or not readable.
func (c *Conf) Settings(ctx context.Context) (Settings, error) {
	s := c.defaults()
	stored, err := c.stored(ctx)
	if err != nil {
		return s, err
	}
	num := func(n number, to *int) {
		value, ok := stored[n.key]
		if !ok {
			return
		}
		v, err := strconv.Atoi(value)
		if err != nil || n.check(v) != nil {
			c.warn(n.key, value)
			return
		}
		*to = v
	}
	duration := func(n number, unit time.Duration, to *time.Duration) {
		v := int(*to / unit)
		num(n, &v)
		*to = time.Duration(v) * unit
	}
	num(rateLimit, &s.RateLimit)
	num(cacheSize, &s.CacheSize)
	duration(cacheMinTTL, time.Second, &s.CacheMinTTL)
	duration(cacheMaxTTL, time.Second, &s.CacheMaxTTL)
	duration(keepQueries, day, &s.KeepQueries)
	duration(keepHistory, day, &s.KeepHistory)
	if s.CacheMinTTL > s.CacheMaxTTL {
		c.warn(cacheMinTTL.key, stored[cacheMinTTL.key])
		s.CacheMinTTL = c.defaults().CacheMinTTL
	}
	for key, to := range map[string]*bool{keyCacheOptimistic: &s.CacheOptimistic, keyRebind: &s.RebindProtection} {
		value, ok := stored[key]
		if !ok {
			continue
		}
		if on, err := strconv.ParseBool(value); err == nil {
			*to = on
		} else {
			c.warn(key, value)
		}
	}
	if value := stored[keyRateLimitExempt]; value != "" {
		if exempt, err := ParseExempt(strings.Split(value, ",")); err == nil {
			s.RateLimitExempt = exempt
		} else {
			c.warn(keyRateLimitExempt, value)
		}
	}
	return s, nil
}

// stored returns the settings in the database by key.
func (c *Conf) stored(ctx context.Context) (map[string]string, error) {
	rows, err := c.opt.DB.QueryContext(ctx, `SELECT key, value FROM setting WHERE key IN (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rateLimit.key, keyRateLimitExempt, cacheSize.key, cacheMinTTL.key, cacheMaxTTL.key, keyCacheOptimistic,
		keepQueries.key, keepHistory.key, keyRebind)
	if err != nil {
		return nil, fmt.Errorf("read DNS settings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, fmt.Errorf("read DNS settings: %w", err)
		}
		out[key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read DNS settings: %w", err)
	}
	return out, nil
}

// SetSettings stores s and hands it on. ErrInvalid for a value out of range.
func (c *Conf) SetSettings(ctx context.Context, s Settings) error {
	s, err := s.normalized()
	if err != nil {
		return err
	}
	exempt := make([]string, 0, len(s.RateLimitExempt))
	for _, p := range s.RateLimitExempt {
		exempt = append(exempt, p.String())
	}
	return c.change(ctx, "store DNS settings", func(ctx context.Context, tx *sql.Tx) error {
		for _, kv := range [][2]string{
			{rateLimit.key, strconv.Itoa(s.RateLimit)},
			{keyRateLimitExempt, strings.Join(exempt, ",")},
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
	}, func() { c.opt.OnSettings(s) })
}

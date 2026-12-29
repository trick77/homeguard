package dnsconf

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/dnsproxy"
)

var (
	// ErrInvalid wraps what is wrong with a new value. The text is safe to show.
	ErrInvalid = errors.New("invalid input")
	// ErrNotFound is a rewrite or an upstream that does not exist.
	ErrNotFound = errors.New("entry not found")
	// ErrExists is a new rewrite or upstream that is there already.
	ErrExists = errors.New("this entry exists already")
)

const keyPauseUntil = "pause_until" // of the table setting, unix ms

// pauses are the minutes a pause may last.
var pauses = []int{5, 30, 60, 1440}

// Options configures a Conf.
type Options struct {
	DB        *sql.DB
	Log       *slog.Logger
	Now       func() time.Time // nil for time.Now
	CacheSize int              // the default while none is stored (from the environment)
	// Upstreams seed the first start only (from the environment); empty then, Start fails.
	Upstreams []dnsproxy.Upstream
	Local     []string // the home network's own domains, normalized; none may become a decoy as a whole
	// Probe asks a new upstream before it is stored. A dnsproxy.CheckError is shown. nil for dnsproxy.Check.
	Probe func(ctx context.Context, u dnsproxy.Upstream) error

	// Called after every change and once by Start, one at a time; nil: not called. They must not change the Conf.
	OnSettings  func(Settings)
	OnPause     func(until time.Time) // zero: not paused
	OnRewrites  func([]Rewrite)
	OnDecoys    func(names []string)
	OnUpstreams func([]dnsproxy.Upstream) // in their order, new values every time
}

// Conf reads and changes the DNS settings, the rewrites, the decoy names and the upstreams. Safe for concurrent use.
type Conf struct {
	opt Options

	// mu is held from the access to the database to the callback, so the last write always wins.
	mu sync.Mutex
}

// New returns a Conf; Start hands on what is stored.
func New(o Options) *Conf {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.OnSettings == nil {
		o.OnSettings = func(Settings) {}
	}
	if o.OnPause == nil {
		o.OnPause = func(time.Time) {}
	}
	if o.OnRewrites == nil {
		o.OnRewrites = func([]Rewrite) {}
	}
	if o.OnDecoys == nil {
		o.OnDecoys = func([]string) {}
	}
	if o.OnUpstreams == nil {
		o.OnUpstreams = func([]dnsproxy.Upstream) {}
	}
	if o.Probe == nil {
		o.Probe = dnsproxy.Check
	}
	return &Conf{opt: o}
}

// Start seeds the upstreams and hands the stored state to the callbacks.
func (c *Conf) Start(ctx context.Context) error {
	if err := c.seedUpstreams(ctx); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.Settings(ctx)
	if err != nil {
		return err
	}
	until, err := c.Pause(ctx)
	if err != nil {
		return err
	}
	rewrites, err := c.Rewrites(ctx)
	if err != nil {
		return err
	}
	decoys, err := c.Decoys(ctx)
	if err != nil {
		return err
	}
	upstreams, err := c.Upstreams(ctx)
	if err != nil {
		return err
	}
	c.opt.OnSettings(s)
	c.opt.OnPause(until)
	c.opt.OnRewrites(rewrites)
	c.opt.OnDecoys(names(decoys))
	c.opt.OnUpstreams(resolvers(upstreams))
	return nil
}

// Pause returns when the pause ends, the zero time when blocking is not paused (also when it has passed).
func (c *Conf) Pause(ctx context.Context) (time.Time, error) {
	var value string
	err := c.opt.DB.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, keyPauseUntil).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read pause: %w", err)
	}
	ms, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		c.warn(keyPauseUntil, value)
		return time.Time{}, nil //nolint:nilerr // an unreadable end counts as no pause, as every unreadable setting
	}
	until := time.UnixMilli(ms)
	if !until.After(c.opt.Now()) {
		return time.Time{}, nil
	}
	return until, nil
}

// SetPause pauses blocking from now on and returns when that ends. ErrInvalid for minutes that are not on offer.
func (c *Conf) SetPause(ctx context.Context, minutes int) (time.Time, error) {
	if !slices.Contains(pauses, minutes) {
		return time.Time{}, fmt.Errorf("%w: a pause lasts 5, 30, 60 or 1440 minutes", ErrInvalid)
	}
	var until time.Time
	err := c.change(ctx, "pause", func(ctx context.Context, tx *sql.Tx) error {
		ms := c.opt.Now().Add(time.Duration(minutes) * time.Minute).UnixMilli()
		until = time.UnixMilli(ms) // as Pause reads it back
		return setSetting(ctx, tx, keyPauseUntil, strconv.FormatInt(ms, 10))
	}, func() { c.opt.OnPause(until) })
	if err != nil {
		return time.Time{}, err
	}
	return until, nil
}

// Resume ends a pause; without one it changes nothing.
func (c *Conf) Resume(ctx context.Context) error {
	return c.change(ctx, "resume", func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM setting WHERE key = ?`, keyPauseUntil)
		return err
	}, func() { c.opt.OnPause(time.Time{}) })
}

func (c *Conf) warn(key, value string) {
	c.opt.Log.Warn("a stored DNS setting is invalid, its default counts", "key", key, "value", value)
}

// change runs f in a transaction, what names it in the error, then done. A caller that goes away in between must not
// leave the running state behind the database, so ctx's end does not count.
func (c *Conf) change(ctx context.Context, what string, f func(context.Context, *sql.Tx) error, done func()) error {
	ctx = context.WithoutCancel(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	tx, err := c.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after the commit
	if err := f(ctx, tx); err != nil {
		if errors.Is(err, ErrInvalid) || errors.Is(err, ErrExists) || errors.Is(err, ErrNotFound) {
			return err // shown as it is
		}
		return fmt.Errorf("%s: %w", what, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	done()
	return nil
}

func setSetting(ctx context.Context, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

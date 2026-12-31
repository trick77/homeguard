// Package update asks GitHub once a day, and when told to, whether there is a newer release. Where
// homeguard came as the package for OPNsense it installs that one too, on the owner's click only.
package update

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	latestURL = "https://api.github.com/repos/trick77/homeguard/releases/latest"
	notesURL  = "https://github.com/trick77/homeguard/releases/tag/"

	keyEnabled = "update_check" // of the table setting; missing: on

	checkEvery  = 24 * time.Hour
	retryAfter  = time.Hour        // after a failed check
	againAfter  = 10 * time.Second // between checks by hand: GitHub answers an address 60 times an hour
	callTimeout = 30 * time.Second
	maxAnswer   = 1 << 20
)

// ErrNoRelease is Check's answer in a build that is no release.
var ErrNoRelease = errors.New("this build is no release, there is nothing to compare")

// Options configures a Checker.
type Options struct {
	DB      *sql.DB
	HTTP    *http.Client
	Version string // the running one; not a release: nothing is ever asked
	Log     *slog.Logger
}

// State is what is known about newer releases.
type State struct {
	Supported bool // false: this build is no release, there is nothing to compare
	Enabled   bool
	Latest    string    // "" before the first answer
	NotesURL  string    // of Latest
	Shown     bool      // the last check counts: the check is on, or somebody asked by hand since it was switched
	Available bool      // Latest is newer than the running version, and Shown
	CheckedAt time.Time // of the last answer, zero before
	LastError string    // of the last check, "" when it went well
}

// Checker knows the latest release. Safe for concurrent use.
type Checker struct {
	opt     Options
	running []int // nil: no release
	wake    chan struct{}

	// asking is held while GitHub is asked, so that no older answer replaces a newer one. It guards tried and next.
	asking sync.Mutex
	tried  time.Time // the end of the last check
	next   time.Time // when Run asks again; kept over a switch off and on, which must not ask again each time

	mu        sync.Mutex // guards what follows
	latest    string
	checkedAt time.Time
	lastError string
	byHand    bool // Check was called since the switch was last set
	switched  int  // how often it was set
}

// New returns a Checker that asks nothing until Run.
func New(o Options) *Checker {
	running, _ := parse(o.Version)
	return &Checker{opt: o, running: running, wake: make(chan struct{}, 1)}
}

// parse reads a release's version, "1.2.3".
func parse(version string) ([]int, bool) {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return nil, false
	}
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 31)
		if err != nil {
			return nil, false
		}
		out = append(out, int(n))
	}
	return out, true
}

// State returns what the last check found.
func (c *Checker) State(ctx context.Context) (State, error) {
	on, err := c.enabled(ctx)
	if err != nil {
		return State{}, err
	}
	s := State{Supported: c.running != nil, Enabled: on}
	c.mu.Lock()
	defer c.mu.Unlock()
	s.Latest, s.CheckedAt, s.LastError = c.latest, c.checkedAt, c.lastError
	s.Shown = on || c.byHand
	if latest, ok := parse(s.Latest); ok {
		s.NotesURL = notesURL + s.Latest
		s.Available = s.Shown && slices.Compare(latest, c.running) > 0
	}
	return s, nil
}

func (c *Checker) enabled(ctx context.Context) (bool, error) {
	var value string
	err := c.opt.DB.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, keyEnabled).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the update check's setting: %w", err)
	}
	return value != "false", nil
}

// SetEnabled switches the check on or off.
func (c *Checker) SetEnabled(ctx context.Context, on bool) error {
	if err := write(ctx, c.opt.DB, on); err != nil {
		return err
	}
	c.look()
	return nil
}

// RestoreTx stores the switch of a backup. Run follows with AfterRestore.
func (c *Checker) RestoreTx(ctx context.Context, tx *sql.Tx, on bool) error {
	return write(ctx, tx, on)
}

// AfterRestore makes Run look at the switch once the transaction of RestoreTx is committed.
func (c *Checker) AfterRestore() { c.look() }

func (c *Checker) look() {
	c.mu.Lock()
	c.byHand = false
	c.switched++
	c.mu.Unlock()
	c.wakeRun()
}

func (c *Checker) wakeRun() {
	select {
	case c.wake <- struct{}{}:
	default: // Run has yet to look, it sees this change too
	}
}

func write(ctx context.Context, db interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}, on bool,
) error {
	if _, err := db.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, keyEnabled, strconv.FormatBool(on)); err != nil {
		return fmt.Errorf("store the update check's setting: %w", err)
	}
	return nil
}

// Check asks now, with the check switched off too. State has the result, a failure included. Right after another check
// it asks nothing: that one's result is as good.
func (c *Checker) Check(ctx context.Context) error {
	if c.running == nil {
		return ErrNoRelease
	}
	c.mu.Lock()
	switched := c.switched
	c.mu.Unlock()
	c.asking.Lock()
	defer c.asking.Unlock()
	if c.tried.IsZero() || time.Since(c.tried) >= againAfter {
		c.check(ctx)
		c.wakeRun() // next has moved, after a failure closer
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Switched off meanwhile: that is the later word.
	if c.switched == switched {
		c.byHand = true
	}
	return nil
}

// Run checks at once and then every day, until ctx ends. While the check is off it asks nothing.
func (c *Checker) Run(ctx context.Context) {
	if c.running == nil {
		return
	}
	for {
		wait := checkEvery
		on, err := c.enabled(ctx)
		switch {
		case err != nil:
			if ctx.Err() == nil {
				c.opt.Log.Warn("looking for a new version failed", "err", err)
			}
			wait = retryAfter
		case on:
			c.asking.Lock()
			if !time.Now().Before(c.next) {
				c.check(ctx)
			}
			wait = time.Until(c.next)
			c.asking.Unlock()
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-c.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// check asks once and sets when to ask again. The caller holds asking.
func (c *Checker) check(ctx context.Context) {
	latest, err := c.ask(ctx)
	if ctx.Err() != nil {
		return // shutting down, or a closed browser, says nothing about GitHub
	}
	c.tried = time.Now()
	c.next = c.tried.Add(checkEvery)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.next = c.tried.Add(retryAfter)
		c.lastError = err.Error()
		c.opt.Log.Warn("looking for a new version failed", "err", err)
		return
	}
	if latest != c.latest {
		c.opt.Log.Info("looked for a new version", "latest", latest, "running", c.opt.Version)
	}
	c.latest, c.checkedAt, c.lastError = latest, c.tried, ""
}

func (c *Checker) ask(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.opt.HTTP.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			if ue.Timeout() {
				return "", errors.New("GitHub did not answer in time")
			}
			err = ue.Err // without the URL
		}
		return "", fmt.Errorf("GitHub cannot be reached: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub answered with status %d", resp.StatusCode)
	}
	var release struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&release); err != nil {
		return "", errors.New("GitHub's answer cannot be read")
	}
	// It ends up in a link.
	if _, ok := parse(release.Tag); !ok {
		return "", errors.New("GitHub's answer names no version")
	}
	return release.Tag, nil
}

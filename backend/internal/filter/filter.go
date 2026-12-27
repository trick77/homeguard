package filter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/trick77/ship/kit/fsx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"
)

const (
	maxListBytes    = 64 << 20
	downloadTimeout = 2 * time.Minute
	// retryAfter is the wait after a round in which a list failed.
	retryAfter = 5 * time.Minute
)

// Options configures a Filter.
type Options struct {
	Lists   []string // URLs
	Allow   []string // domains never blocked, over every other rule
	Block   []string // domains always blocked
	Dir     string   // keeps the last good copy of every list
	Refresh time.Duration
	Client  *http.Client
	Log     *slog.Logger
}

// Verdict is the decision about one name.
type Verdict struct {
	Blocked bool
	Allowed bool   // an allow rule matched: a blocked CNAME target does not count either
	Rule    string // the domain of the rule that decided, "" for none
	Source  string // "allow", "block" or the list's URL
}

// ListState describes one blocklist.
type ListState struct {
	URL       string
	Rules     int
	Skipped   int
	UpdatedAt time.Time // of the copy in use; zero while there is none
	Error     string    // of the last download, "" after a good one
}

type list struct {
	set   *Set
	state ListState
}

// Filter matches names against the configured domains and blocklists. Safe for concurrent use.
type Filter struct {
	opt          Options
	allow, block *Set

	mu    sync.RWMutex
	lists []list
}

// New returns a Filter with the last good copies from Dir loaded: a restart without a connection still blocks.
func New(o Options) *Filter {
	f := &Filter{opt: o, allow: Domains(o.Allow), block: Domains(o.Block)}
	for _, u := range o.Lists {
		l := list{set: newSet(), state: ListState{URL: u}}
		if set, at, err := f.load(u); err == nil {
			l.set = set
			l.state.Rules, l.state.Skipped, l.state.UpdatedAt = set.Rules(), set.Skipped(), at
		} else if !errors.Is(err, os.ErrNotExist) {
			o.Log.Warn("stored blocklist unreadable", "url", u, logging.Err(err))
		}
		f.lists = append(f.lists, l)
	}
	return f
}

// Match decides about a normalized name. The configured domains win over the lists, allow over block; an exception
// in one list counts for all of them.
func (f *Filter) Match(name string) Verdict {
	if r := f.allow.blocks(name); r != "" {
		return Verdict{Allowed: true, Rule: r, Source: "allow"}
	}
	if r := f.block.blocks(name); r != "" {
		return Verdict{Blocked: true, Rule: r, Source: "block"}
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, l := range f.lists {
		if r := l.set.allows(name); r != "" {
			return Verdict{Allowed: true, Rule: r, Source: l.state.URL}
		}
	}
	for _, l := range f.lists {
		if r := l.set.blocks(name); r != "" {
			return Verdict{Blocked: true, Rule: r, Source: l.state.URL}
		}
	}
	return Verdict{}
}

// Lists is the state of every list, in configured order.
func (f *Filter) Lists() []ListState {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]ListState, 0, len(f.lists))
	for _, l := range f.lists {
		out = append(out, l.state)
	}
	return out
}

// Run downloads every list now and then once per Refresh, sooner after a failure, until ctx ends.
func (f *Filter) Run(ctx context.Context) {
	if len(f.opt.Lists) == 0 {
		return
	}
	for {
		wait := f.opt.Refresh
		if !f.Update(ctx) {
			wait = min(wait, retryAfter)
		}
		if !run.Sleep(ctx, wait) {
			return
		}
	}
}

// Update downloads every list once and reports whether all of them succeeded. A failed one keeps its last good
// rules: stale protection beats none.
func (f *Filter) Update(ctx context.Context) bool {
	ok := true
	for i, u := range f.opt.Lists {
		set, err := f.download(ctx, u)
		if ctx.Err() != nil {
			return false
		}
		f.mu.Lock()
		l := &f.lists[i]
		if err != nil {
			ok = false
			l.state.Error = err.Error()
		} else {
			l.set = set
			l.state = ListState{URL: u, Rules: set.Rules(), Skipped: set.Skipped(), UpdatedAt: time.Now()}
		}
		f.mu.Unlock()
		if err != nil {
			f.opt.Log.Warn("blocklist update failed", "url", u, logging.Err(err))
			continue
		}
		f.opt.Log.Info("blocklist updated", "url", u, "rules", set.Rules(), "skipped", set.Skipped())
	}
	return ok
}

func (f *Filter) download(ctx context.Context, url string) (*Set, error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.opt.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxListBytes {
		return nil, fmt.Errorf("larger than %d MiB", maxListBytes>>20)
	}
	set, err := Parse(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	// An error page answered with a 200 must not replace a good list.
	if set.Rules() == 0 {
		return nil, errors.New("no usable rule in the answer")
	}
	if err := fsx.WriteFileAtomic(f.path(url), body, 0o600); err != nil {
		f.opt.Log.Warn("blocklist not stored, a restart starts without it", "url", url, logging.Err(err))
	}
	return set, nil
}

func (f *Filter) load(url string) (*Set, time.Time, error) {
	file, err := os.Open(f.path(url))
	if err != nil {
		return nil, time.Time{}, err
	}
	defer func() { _ = file.Close() }()
	st, err := file.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	set, err := Parse(file)
	return set, st.ModTime(), err
}

func (f *Filter) path(url string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(f.opt.Dir, "list-"+hex.EncodeToString(sum[:8])+".txt")
}

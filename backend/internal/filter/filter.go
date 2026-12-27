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
	"mime"
	"net/http"
	"net/url"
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
	// retryAfter is the wait after a failed download.
	retryAfter = 5 * time.Minute
	// A list in use with at least bigList rules is not replaced by one with less than a tenth of them.
	bigList = 1000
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
	Source  string // "allow", "block" or the list's ListState.URL
}

// ListState describes one blocklist.
type ListState struct {
	URL       string // without user info and query, where a paid list's key is: this goes to the UI and the log
	Rules     int
	Skipped   int
	UpdatedAt time.Time // of the copy in use; zero while there is none
	Error     string    // of the last download, "" after a good one
}

type list struct {
	url   string
	set   *Set
	state ListState
}

// Filter matches names against the configured domains and blocklists. Safe for concurrent use.
type Filter struct {
	opt          Options
	allow, block rules

	mu    sync.RWMutex
	lists []list
}

// New returns a Filter with the last good copies from Dir loaded: a restart without a connection still blocks.
func New(o Options) *Filter {
	f := &Filter{opt: o, allow: domains(o.Allow), block: domains(o.Block)}
	for _, u := range o.Lists {
		l := list{url: u, set: newSet(), state: ListState{URL: display(u)}}
		if set, at, err := f.load(u); err == nil {
			l.set = set
			l.state.Rules, l.state.Skipped, l.state.UpdatedAt = set.Rules(), set.Skipped(), at
		} else if !errors.Is(err, os.ErrNotExist) {
			o.Log.Warn("stored blocklist unreadable", "url", l.state.URL, logging.Err(err))
		}
		f.lists = append(f.lists, l)
	}
	return f
}

// display is rawURL without what may be secret in it.
func display(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "invalid URL"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// Match decides about a normalized name. The configured domains win over the lists, allow over block; a list's
// exception counts for all of them, except against an important rule.
func (f *Filter) Match(name string) Verdict {
	if r := f.allow.match(name); r != "" {
		return Verdict{Allowed: true, Rule: r, Source: "allow"}
	}
	if r := f.block.match(name); r != "" {
		return Verdict{Blocked: true, Rule: r, Source: "block"}
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, step := range []struct {
		of      func(*Set) rules
		blocked bool
	}{
		{func(s *Set) rules { return s.importantAllow }, false},
		{func(s *Set) rules { return s.importantBlock }, true},
		{func(s *Set) rules { return s.allow }, false},
		{func(s *Set) rules { return s.block }, true},
	} {
		for _, l := range f.lists {
			if r := step.of(l.set).match(name); r != "" {
				return Verdict{Blocked: step.blocked, Allowed: !step.blocked, Rule: r, Source: l.state.URL}
			}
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

// Run downloads every list now and then once per Refresh, a failed one alone sooner, until ctx ends.
func (f *Filter) Run(ctx context.Context) {
	if len(f.opt.Lists) == 0 {
		return
	}
	due := make([]time.Time, len(f.opt.Lists))
	for {
		var next time.Time
		for i := range due {
			if !time.Now().Before(due[i]) {
				wait := f.opt.Refresh
				if !f.update(ctx, i) {
					wait = min(wait, retryAfter)
				}
				due[i] = time.Now().Add(wait)
			}
			if next.IsZero() || due[i].Before(next) {
				next = due[i]
			}
		}
		if !run.Sleep(ctx, time.Until(next)) {
			return
		}
	}
}

// update downloads list i and reports success. A failed one keeps its last good rules: stale protection beats none.
func (f *Filter) update(ctx context.Context, i int) bool {
	f.mu.RLock()
	l := f.lists[i]
	f.mu.RUnlock()
	set, err := f.download(ctx, l.url, l.set.Rules())
	if ctx.Err() != nil {
		return false
	}
	if err != nil {
		l.state.Error = err.Error()
		f.opt.Log.Warn("blocklist update failed", "url", l.state.URL, logging.Err(err))
	} else {
		l.set = set
		l.state = ListState{URL: l.state.URL, Rules: set.Rules(), Skipped: set.Skipped(), UpdatedAt: time.Now()}
		f.opt.Log.Info("blocklist updated", "url", l.state.URL, "rules", set.Rules(), "skipped", set.Skipped())
	}
	f.mu.Lock()
	f.lists[i] = l
	f.mu.Unlock()
	return err == nil
}

// download fetches and stores a list; inUse is the number of rules it would replace.
func (f *Filter) download(ctx context.Context, rawURL string, inUse int) (*Set, error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	body, err := f.fetch(ctx, rawURL)
	if err != nil {
		// url.Error repeats the URL, with the secrets display leaves out.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return nil, err
	}
	set, err := Parse(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	// An error page answered with a 200 must not replace a good list.
	if set.Rules() == 0 {
		return nil, errors.New("no usable rule in the answer")
	}
	if inUse >= bigList && set.Rules() < inUse/10 {
		return nil, fmt.Errorf("only %d rules instead of %d, kept the old ones", set.Rules(), inUse)
	}
	if err := fsx.WriteFileAtomic(f.path(rawURL), body, 0o600); err != nil {
		f.opt.Log.Warn("blocklist not stored, a restart starts without it", "url", display(rawURL), logging.Err(err))
	}
	return set, nil
}

func (f *Filter) fetch(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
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
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mt == "text/html" || bytes.HasPrefix(bytes.TrimSpace(body), []byte("<")) {
		return nil, errors.New("a web page, not a list")
	}
	return body, nil
}

func (f *Filter) load(rawURL string) (*Set, time.Time, error) {
	file, err := os.Open(f.path(rawURL))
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

func (f *Filter) path(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return filepath.Join(f.opt.Dir, "list-"+hex.EncodeToString(sum[:8])+".txt")
}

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
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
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
	// A list in use with at least bigList rules is not replaced at once by one with less than a tenth of them.
	bigList = 1000
)

var errCollapsed = errors.New("far fewer rules than before, kept the old ones until the next update")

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
	URL       string // shortened, see display: this goes to the UI and the log
	Rules     int
	Skipped   int
	UpdatedAt time.Time // of the copy in use; zero while there is none
	Error     string    // of the last download, "" after a good one
}

type list struct {
	url       string
	set       *Set
	state     ListState
	collapsed bool // the last download was refused with errCollapsed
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

// display is rawURL without the places a paid list's key can be in: user info, query and all of the path but the file.
func display(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "invalid URL"
	}
	dir, file := path.Split(u.Path)
	if dir != "" && dir != "/" {
		dir = "/…/"
	}
	return u.Scheme + "://" + u.Host + dir + file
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
				due[i] = time.Now().Add(f.update(ctx, i))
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

// update downloads list i and returns the wait until the next time. A failed one keeps its last good rules: stale
// protection beats none.
func (f *Filter) update(ctx context.Context, i int) time.Duration {
	f.mu.RLock()
	l := f.lists[i]
	f.mu.RUnlock()
	wait := f.opt.Refresh
	set, err := f.download(ctx, l)
	if ctx.Err() != nil {
		return wait
	}
	l.collapsed = errors.Is(err, errCollapsed)
	if err != nil {
		if !l.collapsed {
			wait = min(wait, retryAfter)
		}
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
	return wait
}

// download fetches and stores the next copy of l.
func (f *Filter) download(ctx context.Context, l list) (*Set, error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	body, err := f.fetch(ctx, l.url)
	if err != nil {
		return nil, withoutURL(err)
	}
	set, err := Parse(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	// An error page answered with a 200 must not replace a good list.
	if set.Rules() == 0 {
		return nil, errors.New("no usable rule in the answer")
	}
	// Still that small a Refresh later: then the list was rebuilt, not broken for a moment.
	if inUse := l.set.Rules(); inUse >= bigList && set.Rules() < inUse/10 && !l.collapsed {
		return nil, errCollapsed
	}
	if err := fsx.WriteFileAtomic(f.path(l.url), body, 0o600); err != nil {
		f.opt.Log.Warn("blocklist not stored, a restart starts without it", "url", l.state.URL, logging.Err(err))
	}
	return set, nil
}

// withoutURL is a download's error without the URLs in it, which display would have shortened.
func withoutURL(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		err = ue.Err
	}
	// net/http quotes a Location it cannot parse; it has no type to tell it by.
	if strings.Contains(err.Error(), "Location") {
		return errors.New("broken redirect")
	}
	return err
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
	// By the body: a script that prints a list often leaves the type at text/html.
	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("<")) {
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

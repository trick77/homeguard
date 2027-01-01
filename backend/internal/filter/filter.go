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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/fsx"
	"github.com/trick77/ship/kit/logging"
)

const (
	maxListBytes = 64 << 20
	// stallTimeout ends a download that brings nothing, from the request on: some servers put the list together first.
	// One that is only slow goes on up to downloadTimeout, it would start from zero each time. Not longer: the other
	// lists wait for it, those against threats too.
	stallTimeout    = 2 * time.Minute
	downloadTimeout = 5 * time.Minute
	// retryAfter is the wait after a failed download.
	retryAfter = 5 * time.Minute
	// clockCheck is the longest Run waits before it looks at the clock again: a host without a battery clock starts
	// with an old time, and it is set right only once homeguard answers.
	clockCheck = 5 * time.Minute
	// A list in use with at least bigList rules is not replaced at once by one with less than a tenth of them.
	bigList = 1000
)

var (
	errCollapsed = errors.New("far fewer rules than before, kept the old ones until the next update")
	errStalled   = fmt.Errorf("nothing arrived for %v", stallTimeout)
)

// Class says what a list protects from.
type Class string

// The classes of a list. A name on lists of both counts as a threat: that is the one worth an alarm.
const (
	Nuisance Class = "nuisance" // unwanted but no danger, such as trackers
	Threat   Class = "threat"
	Allow    Class = "allow" // a list of exceptions; it counts against nuisance lists, never against threat lists
)

// These block nothing by themselves: Match never sees such a list, only Listed answers for it.
const (
	Resolvers Class = "resolvers" // encrypted DNS resolvers
	Engines   Class = "engines"   // search engines without safe search
)

// ListSpec is one configured list. A pasted one has Content instead of a URL and is never downloaded or stored.
type ListSpec struct {
	ID      int64 // the caller's, handed back in Verdict and ListState
	URL     string
	Content string
	Pasted  bool
	Class   Class
}

// key is what a list is recognized by in the next SetLists: its URL, or the caller's ID for a pasted one.
type key struct {
	url    string // "" for a pasted one
	pasted bool
	id     int64 // 0 for one with a URL
}

func (sp ListSpec) key() key {
	if sp.Pasted {
		return key{pasted: true, id: sp.ID}
	}
	return key{url: sp.URL}
}

// Options configures a Filter.
type Options struct {
	Dir     string // keeps the last good copy of every list
	Refresh time.Duration
	Client  *http.Client
	Log     *slog.Logger
	// OnUpdate, if set, gets a list's state after every download attempt. Run waits for it; it may call the Filter.
	OnUpdate func(ListState)
}

// Verdict is the decision about one name.
type Verdict struct {
	Blocked bool
	Allowed bool   // an allow rule matched; one of class Nuisance vouches for no more than that the name is none
	Rule    string // the domain of the rule that decided, "" for none
	Source  string // "allow", "block" or the list's ListState.URL, so "" for a pasted one
	Class   Class  // of the list that decided, "" for a configured rule
	ListID  int64  // of the list that decided, 0 for a configured rule
	// OwnBlock is the configured block domain that matched too when a threat list decided, else "".
	OwnBlock string
}

// ListState describes one blocklist.
type ListState struct {
	ID        int64
	Class     Class
	URL       string // shortened, see display: this goes to the UI and the log; "" for a pasted list
	Rules     int
	Skipped   int
	UpdatedAt time.Time // of the copy in use; zero while there is none, and always for a pasted list
	// PublishedAt is when the maintainer made the copy in use, zero when the list does not say and for a pasted one.
	PublishedAt time.Time
	Error       string // of the last download, "" after a good one; of the content for a pasted list
}

// list lives as long as its key stays configured, a pasted one only as long as its content. key and sum never change,
// due belongs to Run, Filter.mu guards the rest.
type list struct {
	key
	sum       [sha256.Size]byte // of a pasted list's content
	due       time.Time         // of the next download, zero for at once
	set       *Set
	state     ListState
	asked     bool               // for a download now, whatever due says, see Refresh
	collapsed bool               // the last download was refused with errCollapsed
	cancel    context.CancelFunc // of the download in flight, nil for none
}

// DefaultPolicy is the policy of whoever has no other.
const DefaultPolicy int64 = 1

// PolicySpec is one policy: its own domains and the nuisance and allow lists it uses. Threat lists are no part of it,
// they count for every policy, nor are those only Listed answers for.
type PolicySpec struct {
	ID           int64
	Allow, Block []string // normalized
	Lists        []int64  // ListSpec.ID of the lists of class Nuisance and Allow in use
}

// policy is a PolicySpec in use. Filter.mu guards lists, the rest never changes.
type policy struct {
	allow, block rules
	uses         map[int64]bool // PolicySpec.Lists
	lists        []*list        // the threat lists and those in uses, in the order of SetLists
}

// Filter matches names against the configured domains and blocklists. Safe for concurrent use.
type Filter struct {
	opt  Options
	wake chan struct{} // tells Run that the lists changed

	// setMu guards the stored copies and which lists there are, without holding mu for a file, so Match goes on.
	// Taken before mu.
	setMu sync.Mutex

	mu           sync.RWMutex
	allow, block rules // of every policy
	lists        []*list
	byClass      map[Class][]*list // lists again, each class in the order of SetLists
	policies     map[int64]*policy // DefaultPolicy is always there
}

// New returns a Filter without lists and rules, see SetLists and SetPolicies.
func New(o Options) *Filter {
	return &Filter{opt: o, wake: make(chan struct{}, 1), policies: map[int64]*policy{DefaultPolicy: {}}}
}

// SetPolicies replaces the domains that count for every policy, and all policies. A list that SetLists does not know
// is ignored until it does: the two can be called in either order.
func (f *Filter) SetPolicies(allow, block []string, policies []PolicySpec) {
	a, b := domains(allow), domains(block)
	ps := make(map[int64]*policy, len(policies)+1)
	ps[DefaultPolicy] = &policy{}
	for _, sp := range policies {
		p := &policy{allow: domains(sp.Allow), block: domains(sp.Block), uses: make(map[int64]bool, len(sp.Lists))}
		for _, id := range sp.Lists {
			p.uses[id] = true
		}
		ps[sp.ID] = p
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allow, f.block, f.policies = a, b, ps
	f.resolvePolicies()
}

// resolvePolicies picks every policy's lists out of f.lists. The caller holds f.mu for writing.
func (f *Filter) resolvePolicies() {
	for _, p := range f.policies {
		p.lists = nil
		for _, l := range f.lists {
			switch l.state.Class {
			case Resolvers, Engines: // not even one in uses
			case Threat:
				p.lists = append(p.lists, l)
			default:
				if p.uses[l.state.ID] {
					p.lists = append(p.lists, l)
				}
			}
		}
	}
}

// SetLists replaces the lists. One whose URL was configured before keeps its rules and state. A new one starts with
// the last good copy from Dir, so a restart without a connection still blocks. Run downloads it once that copy is
// Refresh old, at once without one: a restart alone asks no list's server. A pasted one is recognized by its ID and
// parsed here when it is new or its content changed. A list given twice counts once, with its first spec.
func (f *Filter) SetLists(specs []ListSpec) {
	f.setMu.Lock()
	defer f.setMu.Unlock()

	f.mu.RLock()
	old := make(map[key]*list, len(f.lists))
	for _, l := range f.lists {
		old[l.key] = l
	}
	f.mu.RUnlock()

	lists := make([]*list, 0, len(specs))
	kept := make([]ListSpec, 0, len(specs)) // the spec of each of lists
	seen := make(map[key]bool, len(specs))
	for _, sp := range specs {
		k := sp.key()
		if seen[k] {
			continue
		}
		seen[k] = true
		l := old[k]
		switch {
		case sp.Pasted:
			if sum := sha256.Sum256([]byte(sp.Content)); l == nil || l.sum != sum {
				l = newPasted(k, sum, sp.Content)
			}
		case l == nil:
			l = f.newList(sp.URL)
		}
		lists, kept = append(lists, l), append(kept, sp)
	}

	f.mu.Lock()
	for i, l := range lists {
		l.state.ID, l.state.Class = kept[i].ID, kept[i].Class
	}
	f.lists = lists
	f.byClass = make(map[Class][]*list)
	for _, l := range lists {
		f.byClass[l.state.Class] = append(f.byClass[l.state.Class], l)
	}
	f.resolvePolicies()
	for k, l := range old {
		// A removed list's slow download must not hold up the others.
		if !seen[k] && l.cancel != nil {
			l.cancel()
		}
	}
	f.mu.Unlock()
	f.nudge()
}

// nudge makes Run look at the lists again.
func (f *Filter) nudge() {
	select {
	case f.wake <- struct{}{}:
	default: // Run has not seen the last change yet
	}
}

// Refresh has Run download the list with this ListState.ID now, however long it is not due yet, and returns at once.
// Asked during its download it is downloaded once more after that, the answer on its way may be the old one. False
// when no such list is in use or it is a pasted one.
func (f *Filter) Refresh(id int64) bool {
	f.mu.Lock()
	i := slices.IndexFunc(f.lists, func(l *list) bool { return !l.pasted && l.state.ID == id })
	if i >= 0 {
		f.lists[i].asked = true
	}
	f.mu.Unlock()
	if i < 0 {
		return false
	}
	f.nudge()
	return true
}

// Forget deletes the stored copy of a URL that is not configured, and does nothing for one that is.
func (f *Filter) Forget(rawURL string) {
	f.setMu.Lock()
	defer f.setMu.Unlock()
	if f.configured(rawURL) {
		return
	}
	if err := os.Remove(f.path(rawURL)); err != nil && !errors.Is(err, os.ErrNotExist) {
		f.opt.Log.Warn("copy of a removed blocklist not deleted", "url", display(rawURL), logging.Err(err))
	}
}

// Carry makes the stored copy of one URL that of another, with its age, for a list that moved. It does nothing when
// there is none or the other has its own.
func (f *Filter) Carry(from, to string) {
	f.setMu.Lock()
	defer f.setMu.Unlock()
	if _, err := os.Stat(f.path(to)); !errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := os.Rename(f.path(from), f.path(to)); err != nil && !errors.Is(err, os.ErrNotExist) {
		f.opt.Log.Warn("copy of a moved blocklist not kept", "url", display(to), logging.Err(err))
	}
}

func (f *Filter) configured(rawURL string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return slices.ContainsFunc(f.lists, func(l *list) bool { return l.key == key{url: rawURL} })
}

// store keeps body as the last good copy, unless the list was removed meanwhile: its copy may be forgotten already.
func (f *Filter) store(rawURL string, body []byte) error {
	f.setMu.Lock()
	defer f.setMu.Unlock()
	if !f.configured(rawURL) {
		return nil
	}
	return fsx.WriteFileAtomic(f.path(rawURL), body, 0o600)
}

func (f *Filter) newList(rawURL string) *list {
	l := &list{key: key{url: rawURL}, set: newSet(), state: ListState{URL: display(rawURL)}}
	set, at, err := f.load(rawURL)
	if err == nil {
		l.set = set
		l.state.Rules, l.state.Skipped, l.state.UpdatedAt = set.Rules(), set.Skipped(), at
		l.state.PublishedAt = set.Published()
		// One from the future says nothing about its age: the clock was wrong then or is now.
		if set.Rules() > 0 && !at.After(time.Now()) {
			l.due = at.Add(f.opt.Refresh)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		f.opt.Log.Warn("stored blocklist unreadable", "url", l.state.URL, logging.Err(err))
	}
	return l
}

// newPasted is in use whatever its content parses to: the caller refuses a useless one before.
func newPasted(k key, sum [sha256.Size]byte, content string) *list {
	set, err := Parse(strings.NewReader(content))
	l := &list{key: k, sum: sum, set: set, state: ListState{Rules: set.Rules(), Skipped: set.Skipped()}}
	if err != nil {
		l.state.Error = err.Error()
	} else if set.Rules() == 0 {
		l.state.Error = "no usable rule in the list"
	}
	return l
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

// Match decides about a normalized name for a policy, an unknown one counts as DefaultPolicy. The configured domains
// win over the lists, allow over block, but a policy's own block over the allow of every policy. A list's exception
// counts for the policy's other lists too, except against an important rule; one of a nuisance list never counts against
// a threat list: it keeps a site working, it does not vouch for it. The rules of a list of class Allow count like a
// nuisance list's exceptions, all of them. A name that the threat lists block is theirs, whatever else blocks it: only a
// threat raises an alarm.
func (f *Filter) Match(policy int64, name string) Verdict {
	f.mu.RLock()
	defer f.mu.RUnlock()
	p := f.policies[policy]
	if p == nil {
		p = f.policies[DefaultPolicy]
	}
	if r := p.allow.match(name); r != "" {
		return Verdict{Allowed: true, Rule: r, Source: "allow"}
	}
	blocked := p.block.match(name)
	if blocked == "" {
		if r := f.allow.match(name); r != "" {
			return Verdict{Allowed: true, Rule: r, Source: "allow"}
		}
		blocked = f.block.match(name)
	}
	threat := decide(f.byClass[Threat], name, nil)
	if threat.Blocked {
		threat.OwnBlock = blocked
		return threat
	}
	if blocked != "" {
		return Verdict{Blocked: true, Rule: blocked, Source: "block"}
	}
	v := decide(p.lists, name, nil)
	if v.Allowed && threat.Allowed {
		return threat // it vouches for more than a nuisance list's exception, whichever of the two comes first
	}
	return v
}

// Listed is the verdict about a normalized name of the lists of this class among themselves, the zero Verdict for none.
// No policy and no configured domain counts: whether the verdict applies is up to the caller.
func (f *Filter) Listed(class Class, name string) Verdict { return f.ListedExcept(class, name, nil) }

// ListedExcept is Listed as if no list had a blocking rule for a domain that skip is true for; exceptions all count.
// nil skips nothing. skip is called under the Filter's lock and must not call it.
func (f *Filter) ListedExcept(class Class, name string, skip func(domain string) bool) Verdict {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return decide(f.byClass[class], name, skip)
}

// ListedIn reports whether the lists with these IDs, among themselves, have a blocking rule for a normalized name. It
// blocks nothing: the same list may block in one policy and only be asked here for the others.
func (f *Filter) ListedIn(ids []int64, name string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var lists []*list
	for _, l := range f.lists {
		if slices.Contains(ids, l.state.ID) {
			lists = append(lists, l)
		}
	}
	return decide(lists, name, nil).Blocked
}

func (l *list) verdict(blocked bool, rule string) Verdict {
	return Verdict{
		Blocked: blocked, Allowed: !blocked, Rule: rule,
		Source: l.state.URL, Class: l.state.Class, ListID: l.state.ID,
	}
}

// match returns the domain of l's rule that blocks name, or excepts it, "" for none. In a list of class Allow every
// rule excepts. Asked per name, not folded into the set: the class of a list in use can change. skip is as in
// ListedExcept.
func (l *list) match(name string, important, blocks bool, skip func(domain string) bool) string {
	block, allow := l.set.block, l.set.allow
	if important {
		block, allow = l.set.importantBlock, l.set.importantAllow
	}
	switch {
	case l.state.Class == Allow && blocks:
		return ""
	case l.state.Class == Allow:
		if r := allow.match(name); r != "" {
			return r
		}
		return block.match(name)
	case blocks && skip != nil:
		return block.matchExcept(name, skip)
	case blocks:
		return block.match(name)
	}
	return allow.match(name)
}

// matchExcept is match without the domains that skip is true for: the search goes on above them.
func (r rules) matchExcept(name string, skip func(domain string) bool) string {
	want := self
	for d, ok := name, true; ok; _, d, ok = strings.Cut(d, ".") {
		if r[d]&want != 0 && !skip(d) {
			return d
		}
		want = under
	}
	return ""
}

// decide is the verdict of these lists among themselves, the zero Verdict for none; skip is as in ListedExcept. The
// caller holds Filter.mu.
func decide(lists []*list, name string, skip func(domain string) bool) Verdict {
	for _, step := range []struct{ important, blocks bool }{
		{true, false}, {true, true}, {false, false}, {false, true},
	} {
		for _, l := range lists {
			if r := l.match(name, step.important, step.blocks, skip); r != "" {
				return l.verdict(step.blocks, r)
			}
		}
	}
	return Verdict{}
}

// Lists is the state of every list, in the order of SetLists.
func (f *Filter) Lists() []ListState {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]ListState, 0, len(f.lists))
	for _, l := range f.lists {
		out = append(out, l.state)
	}
	return out
}

// Run downloads every list with a URL once per Refresh, counted from its stored copy, a failed one alone sooner and one
// without a copy at once, until ctx ends. One that Refresh asks for comes first.
func (f *Filter) Run(ctx context.Context) {
	for ctx.Err() == nil {
		// Asked anew after every download: the lists may have changed meanwhile.
		l, now := f.nextDue()
		var timer <-chan time.Time // without a list only wake ends the wait
		if l != nil {
			wait := time.Until(l.due)
			if now || wait <= 0 {
				l.due = time.Now().Add(f.update(ctx, l))
				continue
			}
			timer = time.After(min(wait, clockCheck))
		}
		select {
		case <-ctx.Done():
		case <-f.wake:
		case <-timer:
		}
	}
}

// nextDue is the list to download next, nil for none; now when Refresh asked for it.
func (f *Filter) nextDue() (next *list, now bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, l := range f.lists {
		if l.asked {
			return l, true
		}
		if !l.pasted && (next == nil || l.due.Before(next.due)) {
			next = l
		}
	}
	return next, false
}

// update downloads l and returns the wait until the next time. A failed one keeps its last good rules: stale
// protection beats none. The result for a list removed meanwhile is dropped.
func (f *Filter) update(ctx context.Context, l *list) time.Duration {
	wait := f.opt.Refresh
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f.mu.Lock()
	if !slices.Contains(f.lists, l) {
		f.mu.Unlock()
		return wait
	}
	l.cancel = cancel
	before := *l
	l.asked = false // here, not at the end: whoever asks from now on gets another download
	f.mu.Unlock()

	set, err := f.download(dctx, before)

	f.mu.Lock()
	l.cancel = nil
	if ctx.Err() != nil || !slices.Contains(f.lists, l) {
		f.mu.Unlock()
		return wait
	}
	l.collapsed = errors.Is(err, errCollapsed)
	if err != nil {
		if !l.collapsed {
			wait = min(wait, retryAfter)
		}
		l.state.Error = err.Error()
	} else {
		l.set = set
		l.state.Rules, l.state.Skipped = set.Rules(), set.Skipped()
		l.state.UpdatedAt, l.state.PublishedAt, l.state.Error = time.Now(), set.Published(), ""
	}
	st := l.state
	f.mu.Unlock()

	if err != nil {
		f.opt.Log.Warn("blocklist update failed", "url", st.URL, logging.Err(err))
	} else {
		f.opt.Log.Info("blocklist updated", "url", st.URL, "rules", st.Rules, "skipped", st.Skipped)
	}
	if f.opt.OnUpdate != nil {
		f.opt.OnUpdate(st)
	}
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
	// Still that small a whole interval later: then the list was rebuilt, not broken for a moment. A download the owner
	// asked for proves nothing, it may come seconds after the first.
	if inUse := l.set.Rules(); inUse >= bigList && set.Rules() < inUse/10 && (l.asked || !l.collapsed) {
		return nil, errCollapsed
	}
	if err := f.store(l.url, body); err != nil {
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

// progress puts off the end of a stalled download with everything that arrives.
type progress struct {
	io.Reader
	stall *time.Timer
}

func (p progress) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if n > 0 {
		p.stall.Reset(stallTimeout)
	}
	return n, err
}

func (f *Filter) fetch(ctx context.Context, rawURL string) (_ []byte, err error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stall := time.AfterFunc(stallTimeout, func() { cancel(errStalled) })
	defer stall.Stop()
	defer func() {
		// The client only says that it was cancelled.
		if err != nil && errors.Is(context.Cause(ctx), errStalled) {
			err = errStalled
		}
	}()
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
	body, err := io.ReadAll(io.LimitReader(progress{resp.Body, stall}, maxListBytes+1))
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

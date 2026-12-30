// Package addrinfo tells whose network a public address belongs to and what its reputation is, asked of ipverse's Lens
// gateway and kept in the database. For display only: nothing here opens an incident, notifies or blocks.
package addrinfo

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/trick77/homeguard/internal/sealbox"
)

const (
	keySetting = "addr_info_key" // of the table setting
	maxKey     = 512             // characters

	// MaxAddresses is how many addresses a lookup takes, which is the gateway's limit too.
	MaxAddresses = 25

	freshFor   = 7 * 24 * time.Hour  // answered from the cache
	keepFor    = 30 * 24 * time.Hour // shown at all
	pruneEvery = 24 * time.Hour

	maxRetryAfter = time.Hour // the gateway's own cap
	// The waits when the gateway names none.
	quotaPause = time.Hour
	ratePause  = time.Minute

	maxErrorText = 200 // bytes
)

// States of the service.
const (
	StatusOff        = "off" // no key is stored
	StatusReady      = "ready"
	StatusKeyRefused = "key_refused" // no call until the key is changed
	StatusQuota      = "quota"       // no call until State.QuotaResetAt
	StatusFailing    = "failing"     // the last call failed, the next lookup tries again
)

// ErrInvalid wraps what is wrong with a key or a lookup. The text is safe to show.
var ErrInvalid = errors.New("invalid input")

// Options configures a Service.
type Options struct {
	DB *sql.DB
	// HTTP calls the gateway and needs a timeout of its own. Its redirect policy is replaced: a redirect would take the
	// key to another host.
	HTTP *http.Client
	// URL is the gateway's, without the path.
	URL string
	// Key encrypts the stored API key, 32 bytes.
	Key []byte
	Log *slog.Logger
	Now func() time.Time // nil for time.Now
	// KeyChanged is told of every new or removed key; nil: nobody is.
	KeyChanged func()
}

// State is whether the gateway can be asked.
type State struct {
	KeySet       bool
	Status       string
	LastError    string    // short, never with the key; "" unless failing or key_refused
	QuotaResetAt time.Time // zero unless quota
}

// condition is what the last call left behind. The zero value: nothing speaks against the next one.
type condition struct {
	status    string // "" for ready
	lastError string
	until     time.Time // no call before; with StatusQuota also the end of that status
}

// Service looks addresses up. Safe for concurrent use.
type Service struct {
	opt     Options
	box     sealbox.Box
	gateway gateway
	turn    chan struct{} // held during a call: one at a time

	mu   sync.Mutex // guards the stored key and what follows
	gen  int        // counts the changes of the key
	cond condition
}

// New returns a Service; Run keeps its cache small.
func New(o Options) (*Service, error) {
	box, err := sealbox.New(o.Key)
	if err != nil {
		return nil, fmt.Errorf("address details: %w", err)
	}
	target, err := url.JoinPath(o.URL, "api/v1/whois")
	if err != nil {
		return nil, errors.New("address details: the gateway's URL is invalid")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	client := *o.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Service{
		opt: o, box: box, gateway: gateway{http: &client, url: target}, turn: make(chan struct{}, 1),
	}, nil
}

// cgnat is the shared address space between a provider and its customers.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Public says whether a is an address of the internet; no other is ever sent to the gateway.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a) && a.Zone() == ""
}

// State returns whether the gateway can be asked, and if not, why.
func (s *Service) State(ctx context.Context) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, stored, err := s.key(ctx)
	switch {
	case err != nil:
		return State{}, err
	case !stored:
		return State{Status: StatusOff}, nil
	case key == "":
		return State{
			KeySet: true, Status: StatusKeyRefused,
			LastError: "the stored key cannot be decrypted: BACKEND_SECRET_KEY changed since, enter it again",
		}, nil
	}
	st := State{KeySet: true, Status: StatusReady, LastError: s.cond.lastError}
	switch {
	case s.cond.status == StatusQuota:
		if s.opt.Now().Before(s.cond.until) {
			st.Status, st.QuotaResetAt = StatusQuota, s.cond.until
		}
	case s.cond.status != "":
		st.Status = s.cond.status
	}
	return st, nil
}

// key reads the API key: "" with stored true when it cannot be decrypted. The caller holds mu.
func (s *Service) key(ctx context.Context) (key string, stored bool, err error) {
	var value string
	err = s.opt.DB.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, keySetting).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read the gateway's key: %w", err)
	}
	enc, err := base64.StdEncoding.DecodeString(value)
	if err == nil {
		key, err = s.box.Open(enc)
	}
	if err != nil {
		return "", true, nil //nolint:nilerr // State tells
	}
	return key, true, nil
}

// SetKey stores the API key and forgets what the gateway said to the one before. ErrInvalid for a key that cannot be one.
func (s *Service) SetKey(ctx context.Context, key string) error {
	switch {
	case key == "":
		return fmt.Errorf("%w: the key is empty", ErrInvalid)
	case !utf8.ValidString(key) || utf8.RuneCountInString(key) > maxKey:
		return fmt.Errorf("%w: a key has at most %d characters", ErrInvalid, maxKey)
	case strings.ContainsFunc(key, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }):
		return fmt.Errorf("%w: a key has no spaces or line breaks", ErrInvalid)
	}
	value := base64.StdEncoding.EncodeToString(s.box.Seal(key))
	return s.changeKey(ctx, "store the gateway's key", `INSERT INTO setting (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, keySetting, value)
}

// RemoveKey deletes the API key. What was looked up stays.
func (s *Service) RemoveKey(ctx context.Context) error {
	return s.changeKey(ctx, "remove the gateway's key", `DELETE FROM setting WHERE key = ?`, keySetting)
}

func (s *Service) changeKey(ctx context.Context, what, query string, args ...any) error {
	s.mu.Lock()
	// A caller that goes away must not leave a new key with the old one's state.
	if _, err := s.opt.DB.ExecContext(context.WithoutCancel(ctx), query, args...); err != nil {
		s.mu.Unlock()
		return fmt.Errorf("%s: %w", what, err)
	}
	s.gen++
	s.cond = condition{}
	s.mu.Unlock()
	if s.opt.KeyChanged != nil {
		s.opt.KeyChanged()
	}
	return nil
}

// Lookup returns what is known about addrs, in their order. What is missing or stale is asked of the gateway first, when
// that is possible; when not, stale details are returned as they are. Addresses that are not public or none at all are
// left out. ErrInvalid for none or more than MaxAddresses; a failing gateway is no error, the State tells.
func (s *Service) Lookup(ctx context.Context, addrs []string) ([]Info, State, error) {
	return s.LookupWithin(ctx, addrs, freshFor)
}

// LookupWithin is Lookup for a caller to whom details older than maxAge are stale.
func (s *Service) LookupWithin(ctx context.Context, addrs []string, maxAge time.Duration) ([]Info, State, error) {
	if len(addrs) == 0 || len(addrs) > MaxAddresses {
		return nil, State{}, fmt.Errorf("%w: a lookup takes 1 to %d addresses", ErrInvalid, MaxAddresses)
	}
	wanted := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		a, err := netip.ParseAddr(addr)
		if err != nil || !Public(a) {
			continue
		}
		if c := a.Unmap().String(); !slices.Contains(wanted, c) {
			wanted = append(wanted, c)
		}
	}
	if err := s.refresh(ctx, wanted, maxAge); err != nil {
		return nil, State{}, err
	}
	known, err := s.cached(ctx, wanted)
	if err != nil {
		return nil, State{}, err
	}
	st, err := s.State(ctx)
	if err != nil {
		return nil, State{}, err
	}
	out := make([]Info, 0, len(wanted))
	for _, addr := range wanted {
		if i, ok := known[addr]; ok {
			out = append(out, i)
		}
	}
	return out, st, nil
}

// refresh asks the gateway for those of addrs that are missing in the cache or older than maxAge.
func (s *Service) refresh(ctx context.Context, addrs []string, maxAge time.Duration) error {
	due, err := s.due(ctx, addrs, maxAge)
	if err != nil || len(due) == 0 {
		return err
	}
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	// Again: the call that was waited for may have answered it.
	if due, err = s.due(ctx, addrs, maxAge); err != nil || len(due) == 0 {
		return err
	}
	key, gen, err := s.permit(ctx)
	if err != nil || key == "" {
		return err
	}
	// The answer is paid for even if the caller goes away.
	ctx = context.WithoutCancel(ctx)
	infos, err := s.gateway.lookup(ctx, key, due)
	s.settle(gen, key, err)
	if err != nil {
		return nil //nolint:nilerr // settle keeps it for State
	}
	return s.store(ctx, infos)
}

// due returns those of addrs that the cache has nothing about younger than maxAge.
func (s *Service) due(ctx context.Context, addrs []string, maxAge time.Duration) ([]string, error) {
	known, err := s.cached(ctx, addrs)
	if err != nil {
		return nil, err
	}
	oldest := s.opt.Now().Add(-maxAge)
	var due []string
	for _, addr := range addrs {
		if i, ok := known[addr]; !ok || i.CheckedAt.Before(oldest) {
			due = append(due, addr)
		}
	}
	return due, nil
}

// permit returns the key and its generation, or no key when the gateway must not be asked now.
func (s *Service) permit(ctx context.Context) (key string, gen int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cond.status == StatusKeyRefused || s.opt.Now().Before(s.cond.until) {
		return "", 0, nil
	}
	key, _, err = s.key(ctx)
	return key, s.gen, err
}

// settle draws the conclusions from a call that key was used for and that ended with err.
func (s *Service) settle(gen int, key string, err error) {
	text := ""
	if err != nil {
		// It may quote what the other side sent, which may be the key.
		text = strings.ReplaceAll(err.Error(), key, "***")
		if len(text) > maxErrorText {
			text = strings.ToValidUTF8(text[:maxErrorText], "") + "…"
		}
		s.opt.Log.Warn("looking up addresses at the gateway failed", "err", text)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.gen {
		return // the key was changed meanwhile, this says nothing about the new one
	}
	s.cond = condition{}
	if err == nil {
		return
	}
	now := s.opt.Now()
	e, ok := errors.AsType[*gatewayError](err)
	switch {
	case ok && slices.Contains(keyCodes, e.code):
		s.cond = condition{status: StatusKeyRefused, lastError: text}
	case ok && e.code == codeQuota:
		s.cond = condition{status: StatusQuota, until: e.resetAt}
		if e.resetAt.IsZero() {
			s.cond.until = now.Add(cmp.Or(e.retryAfter, quotaPause))
		}
	case ok && e.code == codeRateLimited:
		s.cond = condition{until: now.Add(cmp.Or(e.retryAfter, ratePause))}
	default:
		s.cond = condition{status: StatusFailing, lastError: text}
	}
}

// cached returns what is stored about addrs, stale or not.
func (s *Service) cached(ctx context.Context, addrs []string) (map[string]Info, error) {
	if len(addrs) == 0 {
		return map[string]Info{}, nil
	}
	list, err := json.Marshal(addrs)
	if err != nil {
		return nil, err
	}
	rows, err := s.opt.DB.QueryContext(ctx,
		`SELECT `+Columns+` FROM addr_info ai WHERE ai.addr IN (SELECT value FROM json_each(?))`, string(list))
	if err != nil {
		return nil, fmt.Errorf("read address details: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]Info, len(addrs))
	for rows.Next() {
		var r Row
		if err := rows.Scan(r.Dest()...); err != nil {
			return nil, fmt.Errorf("read address details: %w", err)
		}
		if i := r.Info(); i != nil {
			out[i.Address] = *i
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read address details: %w", err)
	}
	return out, nil
}

// store writes infos as checked now, all or nothing.
func (s *Service) store(ctx context.Context, infos []Info) error {
	tx, err := s.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store address details: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after the commit
	now := s.opt.Now().UnixMilli()
	for _, i := range infos {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO addr_info (addr, checked_at, routed, asn, organization,
			as_country, category, network_role, prefix, prefix_country, ip_class, hostname, threat, feed_count, reputation,
			flagged_percent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			i.Address, now, i.Routed, i.ASN, i.Organization, i.ASCountry, i.Category, i.NetworkRole, i.Prefix,
			i.PrefixCountry, i.IPClass, i.Hostname, i.Threat, i.FeedCount, i.Reputation, i.FlaggedPercent); err != nil {
			return fmt.Errorf("store address details: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store address details: %w", err)
	}
	return nil
}

// Run deletes what is too old to be shown, at once and then every day, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	tick := time.NewTicker(pruneEvery)
	defer tick.Stop()
	for {
		_, err := s.opt.DB.ExecContext(ctx, `DELETE FROM addr_info WHERE checked_at < ?`,
			s.opt.Now().Add(-keepFor).UnixMilli())
		if err != nil && ctx.Err() == nil {
			s.opt.Log.Warn("deleting old address details failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

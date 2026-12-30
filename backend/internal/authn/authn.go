// Package authn is the UI's login:one account whose password is set on the first visit, kept as a bcrypt hash in
// the settings, with the session in a signed cookie.
package authn

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/ratelimit"
	kitsecret "github.com/trick77/ship/kit/secret"

	"github.com/trick77/homeguard/internal/store"
)

const (
	// userName is the only account: the UI asks for a password alone.
	userName = "admin"
	// cookieName never carries the product's name: a rename would log everyone out.
	cookieName = "app_session"
	sessionTTL = 30 * 24 * time.Hour

	keyHash       = "password_hash"
	keyGeneration = "session_generation"

	minSecretBytes   = 32
	minPasswordChars = 10
	// maxPasswordBytes is bcrypt's limit; it ignores what comes after.
	maxPasswordBytes = 72
	maxBody          = 4 << 10
)

// Login attempts pass three throttles, narrow to wide, each spacing its key's attempts and queueing up to its wait,
// refusing past it: per client (an IPv4 address, an IPv6 /64), per network (IPv4 /24, IPv6 /48: one caller holds
// 65,536 /64s) and across all callers. One guessing device spends at most half of its network's turns, so the owner
// still gets in from the device next to it.
const (
	clientGap  = time.Second
	networkGap = 500 * time.Millisecond
	allGap     = 250 * time.Millisecond
	maxWait    = 5 * time.Second
	allMaxWait = 15 * time.Second
)

// refusedGap is the least time between two warnings about a refused API token.
const refusedGap = time.Minute

// Options configures New.
type Options struct {
	Store  *store.Store
	Secret string // BACKEND_SECRET_KEY, at least 32 bytes; the session key is derived from it
	// APIToken is BACKEND_API_TOKEN: a request carrying it reads without a session. "" lets none in.
	APIToken string
	Log      *slog.Logger
}

// Auth is the login.
type Auth struct {
	st       *store.Store
	log      *slog.Logger
	sessions *auth.Sessions
	apiToken string
	// decoy costs a login the usual bcrypt run while there is no password.
	decoy auth.Verifier
	// cred is the current password, nil before the setup. Verifier and generation swap as one: a login checked
	// against the old password never yields a session of the new generation.
	cred atomic.Pointer[credential]
	// change serialises setup and password change, from the check to the swap of cred.
	change sync.Mutex
	turns  []turn
	// refusedAt is when a refused API token was last logged, in Unix nanoseconds, 0 for never.
	refusedAt atomic.Int64
	now       func() time.Time
}

type credential struct {
	verify auth.Verifier
	// generation is carried by every session; one with another generation is logged out.
	generation string
}

// turn is one throttle and what it is keyed by.
type turn struct {
	throttle *ratelimit.Throttle
	key      func(ip string) string
}

// New refuses a short secret and loads the stored password.
func New(ctx context.Context, o Options) (*Auth, error) {
	if len(o.Secret) < minSecretBytes {
		return nil, fmt.Errorf("secret key shorter than %d bytes", minSecretBytes)
	}
	sessions, err := auth.NewSessions(auth.SessionConfig{
		Name: cookieName, Key: auth.DeriveKey(o.Secret, "session"), TTL: sessionTTL,
		// The UI is served over plain http in the home network, where a browser drops a Secure cookie.
		Secure: false,
	})
	if err != nil {
		return nil, err
	}
	decoyHash, err := auth.HashPassword(base64.RawStdEncoding.EncodeToString(auth.RandomKey()))
	if err != nil {
		return nil, fmt.Errorf("hash decoy password: %w", err)
	}
	decoy, err := auth.BcryptVerifier(userName, decoyHash)
	if err != nil {
		return nil, err
	}
	a := &Auth{st: o.Store, log: o.Log, sessions: sessions, apiToken: o.APIToken, decoy: decoy, now: time.Now}
	a.turns = []turn{
		{ratelimit.NewThrottle(clientGap, maxWait), ratelimit.Key},
		{ratelimit.NewThrottle(networkGap, maxWait), ratelimit.PrefixKey(24, 48)},
		{ratelimit.NewThrottle(allGap, allMaxWait), func(string) string { return "" }},
	}
	if err := a.load(ctx); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Auth) load(ctx context.Context) error {
	hash, ok, err := a.st.Setting(ctx, keyHash)
	if err != nil || !ok {
		return err
	}
	gen, _, err := a.st.Setting(ctx, keyGeneration)
	if err != nil {
		return err
	}
	if gen == "" { // removed by hand: kit's group check would take "" for any session
		gen = newGeneration()
		if err := a.st.SetSetting(ctx, keyGeneration, gen); err != nil {
			return err
		}
	}
	verify, err := auth.BcryptVerifier(userName, hash)
	if err != nil {
		return fmt.Errorf("setting %s: %w", keyHash, err)
	}
	a.cred.Store(&credential{verify: verify, generation: gen})
	return nil
}

// Routes registers the auth endpoints on mux.
func (a *Auth) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/auth/state", a.state)
	mux.HandleFunc("POST /api/v1/auth/setup", a.setup)
	mux.HandleFunc("POST /api/v1/auth/login", a.login)
	mux.HandleFunc("POST /api/v1/auth/logout", a.logout)
	mux.Handle("POST /api/v1/auth/password", a.Guard(http.HandlerFunc(a.password)))
}

// Guard lets a request with a valid session through, one with the API token only to read (403 otherwise), and answers
// 401 to the rest, all with a JSON error body. kit's own Guard takes a fixed group; the generation changes with the
// password. The token has no throttle: 32 random characters are not guessed.
func (a *Auth) Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, ok := a.session(r); ok {
			next.ServeHTTP(w, r.WithContext(auth.NewContext(r.Context(), c)))
			return
		}
		if token, ok := httpx.Bearer(r); !ok || !kitsecret.Match(token, a.apiToken) {
			if ok {
				a.warnRefused(r)
			}
			httpx.WriteError(w, http.StatusUnauthorized, "not logged in")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpx.WriteError(w, http.StatusForbidden, "the API token only reads")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), readOnlyKey{}, true)))
	})
}

// warnRefused logs a refused API token, at most once per refusedGap across all callers: tokens have no throttle, a
// caller in a loop would flood the log.
func (a *Auth) warnRefused(r *http.Request) {
	now, last := a.now().UnixNano(), a.refusedAt.Load()
	// A last one in the future means the clock was set back; waiting for it could silence the warning for long.
	if last != 0 && now >= last && now-last < int64(refusedGap) {
		return
	}
	if a.refusedAt.CompareAndSwap(last, now) { // else another request just logged
		a.log.WarnContext(r.Context(), "API token refused", "ip", clientIP(r))
	}
}

type readOnlyKey struct{}

// ReadOnly reports whether Guard let the request in by the API token, not by a session.
func ReadOnly(ctx context.Context) bool {
	ro, _ := ctx.Value(readOnlyKey{}).(bool)
	return ro
}

// session is the request's identity: a valid cookie issued under the current password.
func (a *Auth) session(r *http.Request) (auth.Claims, bool) {
	cred := a.cred.Load()
	if cred == nil {
		return auth.Claims{}, false
	}
	c, ok := a.sessions.Read(r)
	if !ok || c.Subject != userName || !c.HasGroup(cred.generation) {
		return auth.Claims{}, false
	}
	return c, true
}

type stateBody struct {
	Setup    bool `json:"setup"`
	LoggedIn bool `json:"loggedIn"`
	// SignedIn is LoggedIn for a tab still running the UI of 0.13.0 or older: without it that one asks for the
	// password again and again until it is reloaded.
	SignedIn bool `json:"signedIn"`
}

func (a *Auth) state(w http.ResponseWriter, r *http.Request) {
	_, ok := a.session(r)
	httpx.WriteJSON(w, http.StatusOK, stateBody{Setup: a.cred.Load() != nil, LoggedIn: ok, SignedIn: ok})
}

type passwordBody struct {
	Password string `json:"password"`
}

func (a *Auth) setup(w http.ResponseWriter, r *http.Request) {
	var b passwordBody
	if !httpx.DecodeJSON(w, r, &b, maxBody) {
		return
	}
	a.change.Lock()
	defer a.change.Unlock()
	if a.cred.Load() != nil {
		httpx.WriteError(w, http.StatusConflict, errExists.Error())
		return
	}
	if msg := unfit(b.Password); msg != "" {
		httpx.WriteError(w, http.StatusBadRequest, msg)
		return
	}
	cred, err := a.save(r.Context(), b.Password, true)
	if errors.Is(err, errExists) {
		httpx.WriteError(w, http.StatusConflict, errExists.Error())
		return
	}
	if err != nil {
		httpx.ServerError(w, r, err, "password not saved")
		return
	}
	a.log.InfoContext(r.Context(), "password set", "ip", clientIP(r))
	a.startSession(w, r, cred)
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	var b passwordBody
	if !httpx.DecodeJSON(w, r, &b, maxBody) {
		return
	}
	if err := a.wait(r); err != nil {
		if t, ok := errors.AsType[*ratelimit.ThrottledError](err); ok {
			httpx.TooManyRequests(w, t.RetryAfter)
			return
		}
		httpx.WriteError(w, http.StatusServiceUnavailable, "login not checked") // the client left while queued
		return
	}
	cred := a.cred.Load()
	verify := a.decoy
	if cred != nil {
		verify = cred.verify
	}
	if ok := matches(verify, b.Password); !ok || cred == nil {
		a.log.WarnContext(r.Context(), "login refused", "ip", clientIP(r))
		httpx.WriteError(w, http.StatusUnauthorized, "wrong password")
		return
	}
	a.log.InfoContext(r.Context(), "login", "ip", clientIP(r))
	a.startSession(w, r, cred)
}

func (a *Auth) logout(w http.ResponseWriter, _ *http.Request) {
	a.sessions.Clear(w)
	w.WriteHeader(http.StatusNoContent)
}

type changeBody struct {
	Old string `json:"old"`
	New string `json:"new"`
}

func (a *Auth) password(w http.ResponseWriter, r *http.Request) {
	var b changeBody
	if !httpx.DecodeJSON(w, r, &b, maxBody) {
		return
	}
	if msg := unfit(b.New); msg != "" {
		httpx.WriteError(w, http.StatusBadRequest, msg)
		return
	}
	a.change.Lock()
	defer a.change.Unlock()
	if !matches(a.cred.Load().verify, b.Old) { // never nil behind Guard: a password is replaced, not removed
		a.log.WarnContext(r.Context(), "password change refused", "ip", clientIP(r))
		httpx.WriteError(w, http.StatusBadRequest, "old password is wrong")
		return
	}
	cred, err := a.save(r.Context(), b.New, false)
	if err != nil {
		httpx.ServerError(w, r, err, "password not saved")
		return
	}
	a.log.InfoContext(r.Context(), "password changed", "ip", clientIP(r))
	a.startSession(w, r, cred) // the new generation ended this session too
}

// startSession answers 204 with a session of cred's generation.
func (a *Auth) startSession(w http.ResponseWriter, r *http.Request, cred *credential) {
	err := a.sessions.Issue(w, auth.Claims{Subject: userName, Name: userName, Groups: []string{cred.generation}})
	if err != nil {
		httpx.ServerError(w, r, err, "session not created")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// wait waits r's turn, narrow to wide: a caller refused by its own queue takes no place in the shared one.
func (a *Auth) wait(r *http.Request) error {
	ip := clientIP(r)
	for _, t := range a.turns {
		if err := t.throttle.Wait(r.Context(), t.key(ip)); err != nil {
			return err
		}
	}
	return nil
}

var errExists = errors.New("a password is already set")

// save stores pass with a new generation and makes both current; first refuses with errExists when the database
// holds a password already. Called with change held.
func (a *Auth) save(ctx context.Context, pass string, first bool) (*credential, error) {
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}
	verify, err := auth.BcryptVerifier(userName, hash)
	if err != nil {
		return nil, err
	}
	cred := &credential{verify: verify, generation: newGeneration()}
	// A client that leaves now must not leave open which password holds.
	if err := a.write(context.WithoutCancel(ctx), hash, cred.generation, first); err != nil {
		return nil, err
	}
	a.cred.Store(cred)
	return cred, nil
}

func (a *Auth) write(ctx context.Context, hash, generation string, first bool) error {
	tx, err := a.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("save password: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after the commit
	const insert = `INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO `
	const update = insert + `UPDATE SET value = excluded.value`
	query := update
	if first {
		query = insert + `NOTHING`
	}
	res, err := tx.ExecContext(ctx, query, keyHash, hash)
	if err != nil {
		return fmt.Errorf("save password: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("save password: %w", err)
	}
	if n == 0 {
		return errExists
	}
	if _, err := tx.ExecContext(ctx, update, keyGeneration, generation); err != nil {
		return fmt.Errorf("save session generation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("save password: %w", err)
	}
	return nil
}

// ErrNoPassword is Reset's answer when there is nothing to reset.
var ErrNoPassword = errors.New("no password is set")

// Reset removes the password from st: the next start asks for a new one, which comes with a new generation, so no
// session of before is valid again. A running server keeps the old password until it is restarted.
func Reset(ctx context.Context, st *store.Store) error {
	res, err := st.DB.ExecContext(ctx, `DELETE FROM setting WHERE key = ?`, keyHash)
	if err != nil {
		return fmt.Errorf("remove password: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("remove password: %w", err)
	}
	if n == 0 {
		return ErrNoPassword
	}
	return nil
}

// newGeneration is a random number, not a counter: a counter starts over with a new database, and cookies signed
// with the same secret before it would be valid again.
func newGeneration() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails, it aborts the process instead
	return strconv.FormatUint(binary.BigEndian.Uint64(b[:]), 10)
}

// unfit says why pass cannot be a password, "" when it can.
func unfit(pass string) string {
	switch {
	case utf8.RuneCountInString(pass) < minPasswordChars:
		return fmt.Sprintf("password needs at least %d characters", minPasswordChars)
	case len(pass) > maxPasswordBytes:
		return fmt.Sprintf("password is longer than %d bytes", maxPasswordBytes)
	}
	return ""
}

// matches runs bcrypt whatever pass is. It ignores what follows byte 72, so a longer one is refused after it.
func matches(verify auth.Verifier, pass string) bool {
	ok := verify(userName, pass)
	return ok && len(pass) <= maxPasswordBytes
}

// clientIP is the connection's address: no proxy in front, so a forwarding header is the caller's own claim.
func clientIP(r *http.Request) string { return httpx.ClientIP(r, 0) }

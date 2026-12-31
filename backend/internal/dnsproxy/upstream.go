package dnsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/logging"
)

const (
	// attemptTimeout bounds one upstream, so the next one still answers before a client gives up (commonly 5 s).
	attemptTimeout = 2 * time.Second
	// soleTimeout is for an upstream without another one behind it: a resolver on the same network that asks the zones
	// itself may take longer than attemptTimeout for a slow one. Below queryTimeout, or a dead one would only ever be cut
	// off by the query's end, which does not count as its failure.
	soleTimeout = 4 * time.Second
	// ednsSize avoids fragmented UDP answers (DNS flag day 2020).
	ednsSize = 1232
)

// Upstream is a resolver queries are forwarded to. One that keeps connections is an io.Closer as well: Close drops the
// idle ones, and it can still be asked afterwards.
type Upstream interface {
	Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
	// String is safe to show and to log.
	String() string
	// Address is the full spelling ParseUpstream takes, for the database only: it may hold an account's key.
	Address() string
	Encrypted() bool
}

// ParseUpstream reads "192.0.2.1", "192.0.2.1:5353" (plain DNS), "tls://192.0.2.1", "tls://192.0.2.1:853" (DNS over TLS)
// or "https://192.0.2.1/dns-query" (DNS over HTTPS). Only IP addresses: resolving an upstream's name would need the DNS
// it is meant to provide. An error does not quote s, which may hold an account's key.
func ParseUpstream(s string) (Upstream, error) {
	if host, ok := strings.CutPrefix(s, "tls://"); ok {
		ap, ok := parseAddr(host, 853)
		if !ok {
			return nil, errors.New("tls:// needs an IP address")
		}
		return newDoT(ap), nil
	}
	if strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err != nil {
			return nil, errors.New("malformed https:// URL")
		}
		if _, err := netip.ParseAddr(u.Hostname()); err != nil {
			return nil, errors.New("the host of an https:// URL must be an IP address")
		}
		return newHTTPS(u.String(), nil), nil
	}
	ap, ok := parseAddr(s, 53)
	if !ok {
		return nil, errors.New("neither an IP address nor a tls:// or https:// URL")
	}
	return plain{ap.String()}, nil
}

// parseAddr reads an IP address, with port when s names none.
func parseAddr(s string, port uint16) (netip.AddrPort, bool) {
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return netip.AddrPortFrom(ip, port), true
	}
	ap, err := netip.ParseAddrPort(s)
	return ap, err == nil
}

// CheckError is why an upstream is of no use, a sentence that is safe to show: it never quotes the address.
type CheckError string

func (e CheckError) Error() string { return string(e) }

// Check asks u once, before it is taken into use, and returns a CheckError when it is of no use. It leaves no
// connection behind.
func Check(ctx context.Context, u Upstream) error {
	defer closeIdle(u)
	r, err := attempt(ctx, attemptTimeout, u, rootQuestion())
	var (
		wrongName x509.HostnameError
		badCert   *tls.CertificateVerificationError
		noTLS     tls.RecordHeaderError
		status    httpStatus
	)
	switch {
	case errors.As(err, &wrongName):
		return CheckError("The upstream's certificate does not name the address.")
	case errors.As(err, &badCert):
		return CheckError("The upstream's certificate is not trusted.")
	case errors.As(err, &noTLS):
		return CheckError("The upstream does not speak TLS.")
	case errors.As(err, &status):
		return CheckError("The upstream answered " + status.Error() + ".")
	case errors.Is(err, syscall.ECONNREFUSED):
		return CheckError("The upstream refused the connection.")
	case err != nil:
		return CheckError("The upstream did not answer.")
	case noAnswer(r.Rcode):
		return CheckError("The upstream answered " + dns.RcodeToString[r.Rcode] + ".")
	}
	return nil
}

// closeIdle drops the idle connections of u, if it keeps any.
func closeIdle(u Upstream) {
	if c, ok := u.(io.Closer); ok {
		_ = c.Close()
	}
}

type plain struct{ addr string }

func (p plain) String() string  { return p.addr }
func (p plain) Address() string { return p.addr }
func (plain) Encrypted() bool   { return false }

// Exchange takes as long as ctx allows; the clients' own timeouts only have to be no shorter.
func (p plain) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	udp := &dns.Client{Net: "udp", Timeout: queryTimeout, UDPSize: ednsSize}
	r, _, err := udp.ExchangeContext(ctx, q, p.addr)
	if err != nil || !r.Truncated {
		return r, err
	}
	tcp := &dns.Client{Net: "tcp", Timeout: queryTimeout}
	r, _, err = tcp.ExchangeContext(ctx, q, p.addr)
	return r, err
}

type https struct {
	url    string
	client *http.Client
}

// newHTTPS uses rt, or a transport of its own when nil.
func newHTTPS(u string, rt http.RoundTripper) https {
	if rt == nil {
		rt = &http.Transport{
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: attemptTimeout,
			IdleConnTimeout:     90 * time.Second,
			// Without pings a connection the network dropped silently fails every query until the kernel notices.
			HTTP2: &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: attemptTimeout},
		}
	}
	return https{url: u, client: &http.Client{Transport: rt}}
}

// String leaves out path and query, where an account's key may be.
func (h https) String() string {
	u, err := url.Parse(h.url)
	if err != nil {
		return "https"
	}
	return "https://" + u.Host
}

func (h https) Address() string { return h.url }
func (https) Encrypted() bool   { return true }

func (h https) Close() error {
	h.client.CloseIdleConnections()
	return nil
}

// httpStatus is an answer other than 200.
type httpStatus int

func (s httpStatus) Error() string { return fmt.Sprintf("HTTP %d", int(s)) }

func (h https) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := h.client.Do(req)
	if err != nil {
		// url.Error repeats the URL String cuts.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, httpStatus(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, err
	}
	return r, nil
}

// dot is DNS over TLS. A connection carries one query at a time, so there are no answers to match.
type dot struct {
	addr   string
	client *dns.Client
	idle   idleConns
	busy   chan struct{} // holds one entry per query being asked
}

// maxBusyConns bounds the TLS handshakes a client's burst sets off at once: a resolver may limit the connections of
// one address. A query beyond it waits, and may then take over a connection.
const maxBusyConns = 64

func newDoT(ap netip.AddrPort) *dot {
	return &dot{addr: ap.String(), busy: make(chan struct{}, maxBusyConns), client: &dns.Client{
		Net: "tcp-tls", Timeout: attemptTimeout,
		TLSConfig: &tls.Config{ServerName: ap.Addr().WithZone("").String(), MinVersion: tls.VersionTLS12},
	}}
}

func (d *dot) String() string  { return "tls://" + d.addr }
func (d *dot) Address() string { return d.String() }
func (*dot) Encrypted() bool   { return true }
func (d *dot) Close() error    { d.idle.close(); return nil }

func (d *dot) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, d.client.Timeout)
	defer cancel()
	select {
	case d.busy <- struct{}{}:
		defer func() { <-d.busy }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if c := d.idle.take(); c != nil {
		if r, err := d.reuse(ctx, q, c); err == nil {
			return r, nil
		}
	}
	c, err := d.client.DialContext(ctx, d.addr)
	if err != nil {
		return nil, err
	}
	return d.ask(ctx, q, c)
}

// reuse asks on a connection that was idle. It gets half of the time left: one the network dropped silently never
// answers, and the fresh one after it needs some too.
func (d *dot) reuse(ctx context.Context, q *dns.Msg, c *dns.Conn) (*dns.Msg, error) {
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		defer cancel()
	}
	return d.ask(ctx, q, c)
}

// ask keeps c for the next query, unless it failed: a late answer on it would pass for the next one's.
func (d *dot) ask(ctx context.Context, q *dns.Msg, c *dns.Conn) (*dns.Msg, error) {
	r, _, err := d.client.ExchangeWithConnContext(ctx, q, c)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	d.idle.put(c)
	return r, nil
}

const (
	maxIdleConns = 4
	idleTimeout  = 30 * time.Second
)

// idleConns are the connections waiting for the next query, the one used last at the end.
type idleConns struct {
	mu     sync.Mutex
	conns  []idleConn
	closed bool
}

type idleConn struct {
	conn   *dns.Conn
	expire *time.Timer
}

// take returns the connection used last, nil for none.
func (i *idleConns) take() *dns.Conn {
	i.mu.Lock()
	defer i.mu.Unlock()
	n := len(i.conns)
	if n == 0 {
		return nil
	}
	c := i.conns[n-1]
	i.conns = i.conns[:n-1]
	c.expire.Stop()
	return c.conn
}

// put keeps c for idleTimeout. Beyond maxIdleConns the oldest goes, after close c itself.
func (i *idleConns) put(c *dns.Conn) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		_ = c.Close()
		return
	}
	if len(i.conns) == maxIdleConns {
		i.drop(0)
	}
	i.conns = append(i.conns, idleConn{conn: c, expire: time.AfterFunc(idleTimeout, func() { i.expired(c) })})
}

func (i *idleConns) expired(c *dns.Conn) {
	i.mu.Lock()
	defer i.mu.Unlock()
	// Missing when a query took it just now.
	if n := slices.IndexFunc(i.conns, func(ic idleConn) bool { return ic.conn == c }); n >= 0 {
		i.drop(n)
	}
}

func (i *idleConns) close() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.closed = true
	for len(i.conns) > 0 {
		i.drop(0)
	}
}

// drop closes the nth connection; mu is held.
func (i *idleConns) drop(n int) {
	i.conns[n].expire.Stop()
	_ = i.conns[n].conn.Close()
	i.conns = slices.Delete(i.conns, n, n+1)
}

// preferAgain is how long a stand-in is asked first before the configured order counts again.
const preferAgain = 5 * time.Minute

// maxFailures in a row and the upstream asked first loses its place. One is no reason: a lost packet or a slow zone
// would send all the home's queries to the next one, maybe from an encrypted to a plain one.
const maxFailures = 3

// pool asks its upstreams in the configured order, the next one when one fails. One that keeps failing is asked last
// for preferAgain: a dead one costs its timeout a few times, not on every query.
type pool struct {
	ups   []Upstream
	log   *slog.Logger
	count *attempts // nil: not counted
	route *route    // nil: of none

	mu       sync.Mutex
	first    int
	until    time.Time // first counts until then
	failures int       // of first, in a row
	counted  time.Time // when the last of them was noted
}

func (p *pool) start() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.first != 0 && !time.Now().Before(p.until) {
		// On probation: still dead, it is out again after one more failure.
		p.first, p.failures = 0, maxFailures-1
	}
	return p.first
}

// answered notes that the upstream asked first is alive.
func (p *pool) answered(first int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.first == first {
		p.failures = 0
	}
}

// failed notes that first did not answer a query begun at start with err, n did.
func (p *pool) failed(first, n int, start time.Time, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Overlapping failures are one: a client asks for A, AAAA and HTTPS at once, and all three meet the same hiccup.
	if p.first != first || !start.After(p.counted) {
		return
	}
	p.counted = time.Now()
	if p.failures++; p.failures < maxFailures {
		return
	}
	p.first, p.until, p.failures = n, time.Now().Add(preferAgain), 0
	p.log.Warn("upstream keeps failing, another one stands in", "upstream", p.ups[n].String(), logging.Err(err))
}

// noAnswer reports an rcode about the upstream or its path to the zone, not about the name: the next one may know.
func noAnswer(rcode int) bool {
	switch rcode {
	case dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented, dns.RcodeFormatError:
		return true
	}
	return false
}

func (p *pool) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	var (
		errs     []error
		firstErr error
		refusal  *dns.Msg
	)
	start, first := time.Now(), p.start()
	for i := range p.ups {
		if err := ended(ctx); err != nil { // the next one would fail for that alone
			errs = append(errs, err)
			break
		}
		n := (first + i) % len(p.ups)
		r, err := p.attempt(ctx, p.ups[n], q)
		if err != nil {
			err = fmt.Errorf("%s: %w", p.ups[n], err)
			errs = append(errs, err)
			if n == first {
				firstErr = err
			}
			continue
		}
		if n == first {
			p.answered(first)
		}
		if noAnswer(r.Rcode) {
			if refusal == nil {
				refusal = r
			}
			continue
		}
		if firstErr != nil {
			p.failed(first, n, start, firstErr)
		}
		if p.route != nil {
			p.route.noteAnswer()
		}
		return r, nil
	}
	if refusal != nil {
		// SERVFAIL may be about the name alone, REFUSED mostly is about us: an account that ran out.
		if p.route != nil && refusal.Rcode == dns.RcodeRefused {
			p.route.noteFailure(time.Now())
		}
		return refusal, nil
	}
	if len(errs) == 0 {
		return nil, errors.New("no upstream")
	}
	return nil, errors.Join(errs...)
}

// ended returns why ctx is over, nil while it is not. A connection's own deadline, taken from ctx, may pass a moment
// before ctx notices.
func ended(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// attempt asks u as attempt does, and counts it.
func (p *pool) attempt(ctx context.Context, u Upstream, q *dns.Msg) (*dns.Msg, error) {
	limit := attemptTimeout
	if len(p.ups) == 1 {
		limit = soleTimeout
	}
	start := time.Now()
	r, err := attempt(ctx, limit, u, q)
	// Cut off by the shutdown or the query's own timeout: that says nothing about the upstream.
	if err == nil || ended(ctx) == nil {
		p.count.add(p.routeID(), u, time.Since(start), err == nil && !noAnswer(r.Rcode))
	}
	return r, err
}

// attempt asks u once, for limit at most, and takes only an answer to q.
func attempt(ctx context.Context, limit time.Duration, u Upstream, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	r, err := u.Exchange(ctx, q)
	if err != nil {
		return nil, err
	}
	if !r.Response || r.Id != q.Id || len(r.Question) != 1 || r.Question[0].Qtype != q.Question[0].Qtype ||
		!strings.EqualFold(r.Question[0].Name, q.Question[0].Name) {
		return nil, errors.New("answer to another question")
	}
	return r, nil
}

package dnsproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/logging"
)

const (
	// attemptTimeout bounds one upstream, so the next one still answers before a client gives up (commonly 5 s).
	attemptTimeout = 2 * time.Second
	// ednsSize avoids fragmented UDP answers (DNS flag day 2020).
	ednsSize = 1232
)

// Upstream is a resolver queries are forwarded to.
type Upstream interface {
	Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
	String() string
}

// ParseUpstream reads "192.0.2.1", "192.0.2.1:5353" (plain DNS) or "https://192.0.2.1/dns-query" (DNS over HTTPS).
// Only IP addresses: resolving an upstream's name would need the DNS it is meant to provide. An error does not quote s,
// which may hold an account's key.
func ParseUpstream(s string) (Upstream, error) {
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
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return plain{netip.AddrPortFrom(ip, 53).String()}, nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, errors.New("neither an IP address nor an https:// URL")
	}
	return plain{ap.String()}, nil
}

type plain struct{ addr string }

func (p plain) String() string { return p.addr }

func (p plain) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	udp := &dns.Client{Net: "udp", Timeout: attemptTimeout, UDPSize: ednsSize}
	r, _, err := udp.ExchangeContext(ctx, q, p.addr)
	if err != nil || !r.Truncated {
		return r, err
	}
	tcp := &dns.Client{Net: "tcp", Timeout: attemptTimeout}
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
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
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
		r, err := p.attempt(ctx, n, q)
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
		return r, nil
	}
	if refusal != nil {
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

// attempt asks the nth upstream.
func (p *pool) attempt(query context.Context, n int, q *dns.Msg) (r *dns.Msg, err error) {
	ctx, cancel := context.WithTimeout(query, attemptTimeout)
	defer cancel()
	start := time.Now()
	defer func() {
		// Cut off by the shutdown or the query's own timeout: that says nothing about the upstream.
		if err != nil && ended(query) != nil {
			return
		}
		p.count.add(n, time.Since(start), err == nil && !noAnswer(r.Rcode))
	}()
	r, err = p.ups[n].Exchange(ctx, q)
	if err != nil {
		return nil, err
	}
	if !r.Response || r.Id != q.Id || len(r.Question) != 1 || r.Question[0].Qtype != q.Question[0].Qtype ||
		!strings.EqualFold(r.Question[0].Name, q.Question[0].Name) {
		return nil, errors.New("answer to another question")
	}
	return r, nil
}

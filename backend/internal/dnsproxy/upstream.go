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
// Only IP addresses: resolving an upstream's name would need the DNS it is meant to provide.
func ParseUpstream(s string) (Upstream, error) {
	if strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err != nil {
			return nil, err
		}
		if _, err := netip.ParseAddr(u.Hostname()); err != nil {
			return nil, fmt.Errorf("%q: the host must be an IP address", s)
		}
		return newHTTPS(u.String(), nil), nil
	}
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return plain{netip.AddrPortFrom(ip, 53).String()}, nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, fmt.Errorf("%q is neither an IP address nor an https:// URL", s)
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

func (h https) String() string { return h.url }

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

// pool asks its upstreams in the configured order. After a failure the one that answered goes first for preferAgain:
// a dead one costs its timeout once in that time, not on every query, and an encrypted one is not given up for a
// plain stand-in for good.
type pool struct {
	ups []Upstream
	log *slog.Logger

	mu    sync.Mutex
	first int
	until time.Time // first counts until then
}

func (p *pool) start() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !time.Now().Before(p.until) {
		p.first = 0
	}
	return p.first
}

// standIn puts n first after errs. Parallel queries that failed over together log one line.
func (p *pool) standIn(n int, errs []error) {
	p.mu.Lock()
	changed := p.first != n
	p.first, p.until = n, time.Now().Add(preferAgain)
	p.mu.Unlock()
	if changed {
		p.log.Warn("upstream failed, another one stands in", "upstream", p.ups[n].String(), logging.Err(errors.Join(errs...)))
	}
}

func (p *pool) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	var (
		errs     []error
		servfail *dns.Msg
	)
	first := p.start()
	for i := range p.ups {
		n := (first + i) % len(p.ups)
		r, err := p.attempt(ctx, p.ups[n], q)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.ups[n], err))
			continue
		}
		// The next one may still know: this one's own path to the zone can be the broken part.
		if r.Rcode == dns.RcodeServerFailure {
			servfail = r
			continue
		}
		// A SERVFAIL is about one zone; only an upstream that did not answer loses its place.
		if len(errs) > 0 {
			p.standIn(n, errs)
		}
		return r, nil
	}
	if servfail != nil {
		return servfail, nil
	}
	return nil, errors.Join(errs...)
}

func (p *pool) attempt(ctx context.Context, u Upstream, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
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

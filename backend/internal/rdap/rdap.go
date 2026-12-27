// Package rdap asks a domain's registry when the domain was registered.
package rdap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultBootstrap = "https://data.iana.org/rdap/dns.json"

	callTimeout = 15 * time.Second
	// Shorter than callTimeout: a hanging refresh must leave the caller time
	// to query with the old copy.
	bootstrapTimeout = 10 * time.Second

	bootstrapTTL   = 7 * 24 * time.Hour
	bootstrapRetry = time.Hour

	maxBody      = 256 << 10
	maxRedirects = 3
)

// Client looks up registration dates. The zero value is ready to use, and a
// Client is safe for concurrent use; its fields must not change after the first
// call. HTTP's own redirect policy is replaced by the one of this package.
type Client struct {
	HTTP      *http.Client     // nil: a default client
	Now       func() time.Time // nil: time.Now
	Bootstrap string           // empty: IANA's registry of RDAP services

	mu        sync.Mutex
	services  map[string]string // TLD → base URL without a trailing slash
	fetched   time.Time         // when services was loaded
	attempted time.Time         // when the last fetch started
	inflight  *fetch
}

// fetch is one download of the bootstrap file, shared by all who wait for it.
type fetch struct {
	done     chan struct{}
	services map[string]string // set before done closes
	err      error             // set before done closes
}

// Registered returns when domain was registered. known is false, without an
// error, when the registry does not tell: no RDAP service for the TLD, no such
// domain, or no registration date in the answer.
func (c *Client) Registered(ctx context.Context, domain string) (at time.Time, known bool, err error) {
	name, err := normalize(domain)
	if err != nil {
		return time.Time{}, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()

	services, err := c.directory(ctx)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("rdap: load the service directory: %w", err)
	}
	base, ok := services[name[strings.LastIndexByte(name, '.')+1:]]
	if !ok {
		return time.Time{}, false, nil
	}

	status, body, err := c.get(ctx, base+"/domain/"+url.PathEscape(name), "application/rdap+json")
	if err != nil {
		return time.Time{}, false, fmt.Errorf("rdap: look up %s: %w", name, err)
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return time.Time{}, false, nil
	default:
		return time.Time{}, false, fmt.Errorf("rdap: look up %s: status %d", name, status)
	}

	var answer struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return time.Time{}, false, fmt.Errorf("rdap: look up %s: %w", name, err)
	}
	for _, e := range answer.Events {
		if e.Action != "registration" {
			continue
		}
		at, err := time.Parse(time.RFC3339, e.Date)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("rdap: look up %s: registration date: %w", name, err)
		}
		return at, true, nil
	}
	return time.Time{}, false, nil
}

// directory returns the RDAP services by TLD, downloading them when there is no
// copy or the copy is too old.
func (c *Client) directory(ctx context.Context) (map[string]string, error) {
	c.mu.Lock()
	now := c.now()
	if c.services != nil && (now.Sub(c.fetched) < bootstrapTTL || now.Sub(c.attempted) < bootstrapRetry) && c.inflight == nil {
		defer c.mu.Unlock()
		return c.services, nil
	}
	f := c.inflight
	if f == nil {
		f = &fetch{done: make(chan struct{})}
		c.inflight = f
		c.attempted = now
		// Others may wait for this fetch: it outlives the caller that began it.
		go c.refresh(context.WithoutCancel(ctx), f, now)
	}
	c.mu.Unlock()

	select {
	case <-f.done:
		return f.services, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// refresh downloads the bootstrap file and hands the result to all who wait on
// f. When the download fails, the old copy stays and is the result.
func (c *Client) refresh(ctx context.Context, f *fetch, now time.Time) {
	ctx, cancel := context.WithTimeout(ctx, bootstrapTimeout)
	defer cancel()
	services, err := c.download(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		c.services, c.fetched = services, now
	}
	f.services = c.services
	if f.services == nil {
		f.err = err
	}
	c.inflight = nil
	close(f.done)
}

func (c *Client) download(ctx context.Context) (map[string]string, error) {
	addr := c.Bootstrap
	if addr == "" {
		addr = defaultBootstrap
	}
	status, body, err := c.get(ctx, addr, "application/json")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d", status)
	}
	// Each service is a pair: its TLDs, its base URLs.
	var file struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, err
	}
	services := make(map[string]string)
	for _, s := range file.Services {
		if len(s) < 2 {
			continue
		}
		base, ok := firstHTTPS(s[1])
		if !ok {
			continue
		}
		for _, tld := range s[0] {
			services[strings.ToLower(tld)] = base
		}
	}
	if len(services) == 0 {
		return nil, errors.New("no usable service in the file")
	}
	return services, nil
}

func firstHTTPS(bases []string) (string, bool) {
	for _, b := range bases {
		if u, err := url.Parse(b); err == nil && u.Scheme == "https" && u.Host != "" {
			return strings.TrimRight(b, "/"), true
		}
	}
	return "", false
}

// get fetches addr over https. The body is only read for a 200.
func (c *Client) get(ctx context.Context, addr, accept string) (status int, body []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return 0, nil, err
	}
	if req.URL.Scheme != "https" {
		return 0, nil, errors.New("not an https address")
	}
	req.Header.Set("Accept", accept)

	var client http.Client
	if c.HTTP != nil {
		client = *c.HTTP
	}
	client.CheckRedirect = checkRedirect
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, nil
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return 0, nil, err
	}
	if len(body) > maxBody {
		return 0, nil, fmt.Errorf("answer larger than %d bytes", maxBody)
	}
	return resp.StatusCode, body, nil
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return errors.New("redirect away from https refused")
	}
	if len(via) > maxRedirects {
		return fmt.Errorf("more than %d redirects", maxRedirects)
	}
	return nil
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// normalize returns domain in lower case without its root dot, or an error when
// it is no domain name below a TLD. Internationalized names come in as punycode.
func normalize(domain string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(domain, "."))
	labels := strings.Split(name, ".")
	if len(name) > 253 || len(labels) < 2 {
		return "", fmt.Errorf("rdap: not a domain name: %q", domain)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return "", fmt.Errorf("rdap: not a domain name: %q", domain)
		}
	}
	return name, nil
}

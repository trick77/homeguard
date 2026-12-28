// Package config reads the server's settings from BACKEND_* variables.
package config

import (
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/trick77/ship/kit/env"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
)

// DefaultAddr is where the API and the UI listen.
const DefaultAddr = ":3080"

// Config is the server's configuration.
type Config struct {
	Addr      string   // API and UI
	DNSAddrs  []string // DNS, UDP and TCP on each
	DataDir   string   // the database and the last good copy of every blocklist
	Upstreams []dnsproxy.Upstream
	Local     dnsproxy.Local
	Clients   []netip.Prefix // served besides loopback and private ranges
	CacheSize int
	Refresh   time.Duration
	// Secret signs the sessions and encrypts the notification channels.
	Secret string
	// Lists, Allow and Block seed the first start only.
	Lists []string
	Allow []string
	Block []string
	// LLMModel rates signals, LLMTextModel writes. Their keys are llmwire's own variables.
	LLMModel     string
	LLMTextModel string
	// The budget of a day, for both together. Tokens are input plus output.
	LLMDailyCalls  int64
	LLMDailyTokens int64
}

// minSecretChars is what a generated key easily has and a made-up password rarely does.
const minSecretChars = 32

// maxCacheSize is dnsconf's limit: a larger default would make the DNS settings impossible to save.
const maxCacheSize = 1_000_000

// Load reads the configuration through lookup and reports every fault at once.
func Load(lookup func(string) string) (Config, error) {
	r := env.New(lookup)
	c := Config{
		Addr:      r.String("BACKEND_ADDR", DefaultAddr),
		DNSAddrs:  dnsAddrs(r),
		DataDir:   r.String("BACKEND_DATA_DIR", "./data"),
		CacheSize: r.Int("BACKEND_CACHE_SIZE", 10_000),
		Refresh:   r.Duration("BACKEND_BLOCKLIST_REFRESH", 24*time.Hour),
		Secret:    r.String("BACKEND_SECRET_KEY", ""),

		LLMModel:       r.String("BACKEND_LLM_MODEL", "glm-5.3-flash"),
		LLMDailyCalls:  positive(r, "BACKEND_LLM_DAILY_CALLS", 200),
		LLMDailyTokens: positive(r, "BACKEND_LLM_DAILY_TOKENS", 400_000),
	}
	c.LLMTextModel = r.String("BACKEND_LLM_TEXT_MODEL", c.LLMModel)
	if utf8.RuneCountInString(c.Secret) < minSecretChars {
		r.Fail("BACKEND_SECRET_KEY is required, at least %d characters", minSecretChars)
	}
	upstreams := r.List("BACKEND_UPSTREAMS", nil)
	if len(upstreams) == 0 {
		r.Fail("BACKEND_UPSTREAMS is required")
	}
	for i, s := range upstreams {
		u, err := dnsproxy.ParseUpstream(s)
		if err != nil {
			r.Fail("BACKEND_UPSTREAMS: entry %d: %w", i+1, err)
			continue
		}
		c.Upstreams = append(c.Upstreams, u)
	}
	c.Local = loadLocal(r)
	for _, s := range r.List("BACKEND_CLIENTS", nil) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			r.Fail("BACKEND_CLIENTS: %q is not a network such as 2001:db8::/56", s)
			continue
		}
		c.Clients = append(c.Clients, p.Masked())
	}
	for i, s := range r.List("BACKEND_BLOCKLISTS", nil) {
		if u, err := url.Parse(s); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			// By number: the URL may hold a key, and this goes to the log.
			r.Fail("BACKEND_BLOCKLISTS: entry %d is not an http(s) URL", i+1)
			continue
		}
		c.Lists = append(c.Lists, s)
	}
	c.Allow = domains(r, "BACKEND_ALLOW")
	c.Block = domains(r, "BACKEND_BLOCK")
	if c.CacheSize < 0 {
		r.Fail("BACKEND_CACHE_SIZE: must be at least 0")
	}
	// Not a fault: a server that does not start takes the home's DNS down.
	c.CacheSize = min(c.CacheSize, maxCacheSize)
	if c.Refresh < time.Hour {
		r.Fail("BACKEND_BLOCKLIST_REFRESH: must be at least 1h")
	}
	return c, r.Err()
}

// dnsAddrs reads "192.0.2.1:53", "[2001:db8::1]:53" and ":53", every address of the host.
func dnsAddrs(r *env.Reader) []string {
	const name = "BACKEND_DNS_ADDR"
	addrs := r.List(name, []string{":5353"})
	if len(addrs) == 0 {
		r.Fail("%s: names no address", name)
	}
	seen, ports := map[netip.AddrPort]bool{}, map[uint16]int{}
	for _, s := range addrs {
		full := s
		if strings.HasPrefix(s, ":") {
			full = "[::]" + s
		}
		ap, err := netip.ParseAddrPort(full)
		if err != nil {
			r.Fail("%s: %q is not an address with a port such as 192.0.2.1:53, [2001:db8::1]:53 or :53", name, s)
			continue
		}
		if seen[ap] {
			r.Fail("%s: %q is there twice", name, s)
		}
		seen[ap] = true
		ports[ap.Port()]++
	}
	for ap := range seen {
		// Else the second one finds the port taken, and the error reads as if another program held it. 0.0.0.0 too:
		// Go opens one socket for IPv4 and IPv6 for it.
		if ap.Addr().IsUnspecified() && ports[ap.Port()] > 1 {
			r.Fail("%s: port %d of every address leaves none for another entry", name, ap.Port())
			break
		}
	}
	return addrs
}

func loadLocal(r *env.Reader) dnsproxy.Local {
	l := dnsproxy.Local{Domains: domains(r, "BACKEND_LOCAL_DOMAINS")}
	s := r.String("BACKEND_LOCAL_UPSTREAM", "")
	if s == "" {
		if len(l.Domains) > 0 {
			r.Fail("BACKEND_LOCAL_DOMAINS needs BACKEND_LOCAL_UPSTREAM")
		}
		return l
	}
	u, err := dnsproxy.ParseUpstream(s)
	if err != nil {
		r.Fail("BACKEND_LOCAL_UPSTREAM: %w", err)
		return l
	}
	l.Upstream = u
	return l
}

func positive(r *env.Reader, name string, def int) int64 {
	n := r.Int(name, def)
	if n <= 0 {
		r.Fail("%s: must be more than 0", name)
	}
	return int64(n)
}

func domains(r *env.Reader, name string) []string {
	var out []string
	for _, s := range r.List(name, nil) {
		d := filter.Normalize(s)
		if !filter.ValidName(d) {
			r.Fail("%s: %q is not a domain", name, s)
			continue
		}
		out = append(out, d)
	}
	return out
}

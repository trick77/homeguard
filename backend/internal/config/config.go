// Package config reads the server's settings from BACKEND_* variables.
package config

import (
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/trick77/ship/kit/env"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
)

// DefaultAddr is where the API and the UI listen.
const DefaultAddr = ":3080"

// DefaultDataDir holds the database unless BACKEND_DATA_DIR names another directory.
const DefaultDataDir = "./data"

// Config is the server's configuration.
type Config struct {
	Addr      string              // API and UI
	DNSAddrs  []string            // DNS, UDP and TCP on each
	DataDir   string              // the database and the last good copy of every blocklist
	Upstreams []dnsproxy.Upstream // seed the first start only, which fails without any
	Local     dnsproxy.Local
	Clients   []netip.Prefix // served besides loopback and private ranges
	CacheSize int
	Refresh   time.Duration
	// Secret signs the sessions and encrypts the notification channels and the address gateway's key.
	Secret string
	// APIToken lets a caller without a session read the API; "" lets none.
	APIToken string
	// LLMModel rates signals, LLMTextModel writes. Their keys are llmwire's own variables.
	LLMModel     string
	LLMTextModel string
	// The budget of a day, for both together. Tokens are input plus output.
	LLMDailyCalls  int64
	LLMDailyTokens int64
	// AddrInfoURL is the gateway that knows whose an address is. Its key is set in the UI.
	AddrInfoURL string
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
		DataDir:   r.String("BACKEND_DATA_DIR", DefaultDataDir),
		CacheSize: r.Int("BACKEND_CACHE_SIZE", 10_000),
		Refresh:   r.Duration("BACKEND_BLOCKLIST_REFRESH", 24*time.Hour),
		Secret:    r.String("BACKEND_SECRET_KEY", ""),
		APIToken:  r.String("BACKEND_API_TOKEN", ""),

		LLMModel:       r.String("BACKEND_LLM_MODEL", "glm-5.3-flash"),
		LLMDailyCalls:  positive(r, "BACKEND_LLM_DAILY_CALLS", 200),
		LLMDailyTokens: positive(r, "BACKEND_LLM_DAILY_TOKENS", 400_000),
		AddrInfoURL:    r.String("BACKEND_ADDRINFO_URL", "https://gateway.ipverse.net"),
	}
	if !httpURL(c.AddrInfoURL) {
		r.Fail("BACKEND_ADDRINFO_URL is not an http(s) URL")
	} else if !keepsKey(c.AddrInfoURL) {
		r.Fail("BACKEND_ADDRINFO_URL must be https, its key would travel in the clear; http is for loopback only")
	}
	c.LLMTextModel = r.String("BACKEND_LLM_TEXT_MODEL", c.LLMModel)
	if utf8.RuneCountInString(c.Secret) < minSecretChars {
		r.Fail("BACKEND_SECRET_KEY is required, at least %d characters", minSecretChars)
	}
	if c.APIToken != "" {
		if utf8.RuneCountInString(c.APIToken) < minSecretChars {
			r.Fail("BACKEND_API_TOKEN needs at least %d characters", minSecretChars)
		}
		// No Authorization header can carry such a token: it would be refused on every request.
		if strings.ContainsFunc(c.APIToken, unicode.IsSpace) {
			r.Fail("BACKEND_API_TOKEN must not contain whitespace")
		}
		// The token travels in the clear, the key encrypts the channels.
		if c.APIToken == c.Secret {
			r.Fail("BACKEND_API_TOKEN must differ from BACKEND_SECRET_KEY")
		}
	}
	for i, s := range r.List("BACKEND_UPSTREAMS", nil) {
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

func httpURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// keepsKey reports whether a key sent to the URL s stays private: over https, or on this machine.
func keepsKey(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if u.Scheme == "https" || strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.IsLoopback()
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

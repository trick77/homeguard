package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const secret = "0123456789abcdef0123456789abcdef"

// load has a good secret unless vars set one.
func load(vars map[string]string) (Config, error) {
	return Load(func(k string) string {
		if v, ok := vars[k]; ok || k != "BACKEND_SECRET_KEY" {
			return v
		}
		return secret
	})
}

func TestLoad_secret(t *testing.T) {
	c, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1"})
	if err != nil || c.Secret != secret {
		t.Errorf("secret = %q, %v", c.Secret, err)
	}
	for _, s := range []string{"", secret[1:]} {
		_, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_SECRET_KEY": s})
		if err == nil || !strings.Contains(err.Error(), "BACKEND_SECRET_KEY") {
			t.Errorf("a secret of %d characters: %v", len(s), err)
		}
		if s != "" && err != nil && strings.Contains(err.Error(), s) {
			t.Errorf("the error quotes the secret: %v", err)
		}
	}
}

func TestLoad_apiToken(t *testing.T) {
	const token = "fedcba9876543210fedcba9876543210"
	for _, tt := range []struct {
		name, token string
		ok          bool
	}{
		{"none", "", true},
		{"32 characters", token, true},
		{"31 characters", token[1:], false},
		{"the secret key", secret, false},
		{"a space inside", token + " " + token, false},
		{"a tab inside", token + "\t" + token, false},
	} {
		c, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_API_TOKEN": tt.token})
		if tt.ok {
			if err != nil || c.APIToken != tt.token {
				t.Errorf("%s: token = %q, %v", tt.name, c.APIToken, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "BACKEND_API_TOKEN") {
			t.Errorf("%s: %v, want an error naming BACKEND_API_TOKEN", tt.name, err)
		} else if strings.Contains(err.Error(), tt.token) {
			t.Errorf("%s: the error quotes the token: %v", tt.name, err)
		}
	}
}

func TestLoad_defaults(t *testing.T) {
	c, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1, https://192.0.2.2/dns-query"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != DefaultAddr || !slices.Equal(c.DNSAddrs, []string{":5353"}) || c.Refresh != 24*time.Hour || c.CacheSize != 10_000 {
		t.Errorf("defaults = %+v", c)
	}
	if len(c.Upstreams) != 2 || c.Upstreams[0].String() != "192.0.2.1:53" {
		t.Errorf("upstreams = %v", c.Upstreams)
	}
	if c.LLMModel != "glm-5.3-flash" || c.LLMTextModel != "glm-5.3-flash" || c.LLMDailyCalls != 200 ||
		c.LLMDailyTokens != 400_000 {
		t.Errorf("model = %+v", c)
	}
	if c.AddrInfoURL != "https://gateway.ipverse.net" {
		t.Errorf("address gateway = %q", c.AddrInfoURL)
	}
}

func TestLoad_addrInfoURL(t *testing.T) {
	for v, ok := range map[string]bool{
		"https://gateway.example/lens": true, "https://192.0.2.1": true,
		"gateway.example": false, "ftp://gateway.example": false, "https://": false,
		// The key must not cross a network in the clear.
		"http://127.0.0.1:9000": true, "http://127.1.2.3": true, "http://[::1]:9000": true,
		"http://localhost:9000": true, "http://LOCALHOST": true,
		"http://gateway.example": false, "http://192.168.1.2:9000": false, "http://[2001:db8::1]": false,
		"http://localhost.example": false, "http://127.0.0.1.example": false, "http://localhost@gateway.example": false,
	} {
		c, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_ADDRINFO_URL": v})
		if ok && (err != nil || c.AddrInfoURL != v) {
			t.Errorf("%s = %q, %v", v, c.AddrInfoURL, err)
		}
		if !ok && (err == nil || !strings.Contains(err.Error(), "BACKEND_ADDRINFO_URL")) {
			t.Errorf("%s: %v", v, err)
		}
	}
}

func TestLoad_dnsAddrs(t *testing.T) {
	for v, want := range map[string][]string{
		":53":          {":53"},
		"192.0.2.1:53": {"192.0.2.1:53"},
		"192.0.2.1:53, [2001:db8::1]:53,[fe80::1%em0]:53": {"192.0.2.1:53", "[2001:db8::1]:53", "[fe80::1%em0]:53"},
	} {
		c, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_DNS_ADDR": v})
		if err != nil || !slices.Equal(c.DNSAddrs, want) {
			t.Errorf("%q = %q, %v", v, c.DNSAddrs, err)
		}
	}
	for _, v := range []string{
		",", "192.0.2.1", "2001:db8::1:53", "router.example:53", ":dns", ":53,:53", ":53,[::]:53",
		":53,127.0.0.1:53", "192.0.2.1:53,0.0.0.0:53", "0.0.0.0:53,[::]:53",
		"[2001:db8::1]:53,[2001:db8:0::1]:53",
	} {
		_, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_DNS_ADDR": v})
		if err == nil || !strings.Contains(err.Error(), "BACKEND_DNS_ADDR") {
			t.Errorf("%q: %v", v, err)
		}
	}
}

func TestLoad_model(t *testing.T) {
	c, err := load(map[string]string{
		"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_LLM_MODEL": "a", "BACKEND_LLM_TEXT_MODEL": "b",
		"BACKEND_LLM_DAILY_CALLS": "1", "BACKEND_LLM_DAILY_TOKENS": "2",
	})
	if err != nil || c.LLMModel != "a" || c.LLMTextModel != "b" || c.LLMDailyCalls != 1 || c.LLMDailyTokens != 2 {
		t.Errorf("config = %+v, %v", c, err)
	}
	c, err = load(map[string]string{
		"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_LLM_MODEL": "a", "BACKEND_LLM_TEXT_MODEL": "",
	})
	if err != nil || c.LLMTextModel != "a" {
		t.Errorf("text model = %q, %v, want the first one", c.LLMTextModel, err)
	}
	for _, name := range []string{"BACKEND_LLM_DAILY_CALLS", "BACKEND_LLM_DAILY_TOKENS"} {
		for _, v := range []string{"0", "-1", "many"} {
			_, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", name: v})
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s=%s: %v", name, v, err)
			}
		}
	}
}

func TestLoad_cacheSize(t *testing.T) {
	for size, want := range map[string]int{"0": 0, "1000000": 1_000_000, "1000001": 1_000_000, "50000000": 1_000_000} {
		c, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_CACHE_SIZE": size})
		if err != nil || c.CacheSize != want {
			t.Errorf("%s = %d, %v, want %d", size, c.CacheSize, err, want)
		}
	}
	_, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_CACHE_SIZE": "-1"})
	if err == nil || !strings.Contains(err.Error(), "BACKEND_CACHE_SIZE: must be at least 0") {
		t.Errorf("-1: %v", err)
	}
}

func TestLoad_everything(t *testing.T) {
	c, err := load(map[string]string{
		"BACKEND_UPSTREAMS":      "192.0.2.1",
		"BACKEND_LOCAL_UPSTREAM": "192.168.1.1",
		"BACKEND_LOCAL_DOMAINS":  "Home.arpa.",
		"BACKEND_CLIENTS":        "2001:db8::1/56",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Local.Upstream.String() != "192.168.1.1:53" || c.Local.Domains[0] != "home.arpa" {
		t.Errorf("local = %+v", c.Local)
	}
	if c.Clients[0].String() != "2001:db8::/56" {
		t.Errorf("config = %+v", c)
	}
}

func TestLoad_reportsEveryFault(t *testing.T) {
	_, err := load(map[string]string{
		"BACKEND_UPSTREAMS":         "dns.example",
		"BACKEND_LOCAL_DOMAINS":     "home.arpa,no spaces",
		"BACKEND_CLIENTS":           "everyone",
		"BACKEND_CACHE_SIZE":        "-1",
		"BACKEND_BLOCKLIST_REFRESH": "1m",
	})
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{
		"BACKEND_UPSTREAMS", "BACKEND_LOCAL_UPSTREAM", `"no spaces" is not a domain`, "BACKEND_CLIENTS",
		"BACKEND_CACHE_SIZE", "BACKEND_BLOCKLIST_REFRESH",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %s: %v", want, err)
		}
	}
	// None is a fault of the first start only, which the database knows.
	for _, s := range []string{"", ",", " , "} {
		if c, err := load(map[string]string{"BACKEND_UPSTREAMS": s}); err != nil || len(c.Upstreams) != 0 {
			t.Errorf("BACKEND_UPSTREAMS=%q = %v, %v", s, c.Upstreams, err)
		}
	}
	if _, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_LOCAL_UPSTREAM": "router"}); err == nil {
		t.Error("a local upstream by name passed")
	}
}

package config

import (
	"strings"
	"testing"
	"time"
)

func load(vars map[string]string) (Config, error) {
	return Load(func(k string) string { return vars[k] })
}

func TestLoad_defaults(t *testing.T) {
	c, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1, https://192.0.2.2/dns-query"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != DefaultAddr || c.DNSAddr != ":5353" || c.Refresh != 24*time.Hour || c.CacheSize != 10_000 {
		t.Errorf("defaults = %+v", c)
	}
	if len(c.Upstreams) != 2 || c.Upstreams[0].String() != "192.0.2.1:53" {
		t.Errorf("upstreams = %v", c.Upstreams)
	}
}

func TestLoad_everything(t *testing.T) {
	c, err := load(map[string]string{
		"BACKEND_UPSTREAMS":      "192.0.2.1",
		"BACKEND_LOCAL_UPSTREAM": "192.168.1.1",
		"BACKEND_LOCAL_DOMAINS":  "Home.arpa.",
		"BACKEND_CLIENTS":        "2001:db8::1/56",
		"BACKEND_BLOCKLISTS":     "https://lists.example/a.txt",
		"BACKEND_ALLOW":          "good.example",
		"BACKEND_BLOCK":          "bad.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Local.Upstream.String() != "192.168.1.1:53" || c.Local.Domains[0] != "home.arpa" {
		t.Errorf("local = %+v", c.Local)
	}
	if c.Clients[0].String() != "2001:db8::/56" || len(c.Lists) != 1 || c.Allow[0] != "good.example" || c.Block[0] != "bad.example" {
		t.Errorf("config = %+v", c)
	}
}

func TestLoad_reportsEveryFault(t *testing.T) {
	_, err := load(map[string]string{
		"BACKEND_UPSTREAMS":         "dns.example",
		"BACKEND_LOCAL_DOMAINS":     "home.arpa",
		"BACKEND_CLIENTS":           "everyone",
		"BACKEND_BLOCKLISTS":        "ftp://lists.example",
		"BACKEND_ALLOW":             "no spaces",
		"BACKEND_CACHE_SIZE":        "-1",
		"BACKEND_BLOCKLIST_REFRESH": "1m",
	})
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{
		"BACKEND_UPSTREAMS", "BACKEND_LOCAL_UPSTREAM", "BACKEND_CLIENTS", "BACKEND_BLOCKLISTS", "BACKEND_ALLOW",
		"BACKEND_CACHE_SIZE", "BACKEND_BLOCKLIST_REFRESH",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %s: %v", want, err)
		}
	}
	for _, s := range []string{"", ",", " , "} {
		if _, err := load(map[string]string{"BACKEND_UPSTREAMS": s}); err == nil {
			t.Errorf("BACKEND_UPSTREAMS=%q passed", s)
		}
	}
	if _, err := load(map[string]string{"BACKEND_UPSTREAMS": "192.0.2.1", "BACKEND_LOCAL_UPSTREAM": "router"}); err == nil {
		t.Error("a local upstream by name passed")
	}
}

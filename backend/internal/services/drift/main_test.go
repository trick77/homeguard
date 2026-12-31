package main

import (
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/services"
)

func TestSources(t *testing.T) {
	var mapped map[string]mapping
	if err := json.Unmarshal(sourcesFile, &mapped); err != nil {
		t.Fatal(err)
	}
	for id := range mapped {
		if !services.Known(id) {
			t.Errorf("sources.json: unknown service %q", id)
		}
	}
}

func TestParseV2fly(t *testing.T) {
	f, err := parseV2fly(strings.NewReader(`# a comment
include:other
include:ads @ads

Bare.example # behind it
domain:typed.example @cn @!cn
full:one.example
full:ads.example @cn @ads
regexp:^a.*\.example$
keyword:word
bad!.example
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := (names{"bare.example": true, "typed.example": true, "one.example": false}); !maps.Equal(f.names, want) {
		t.Errorf("names %v, want %v", f.names, want)
	}
	if len(f.includes) != 1 || f.includes[0] != "other" {
		t.Errorf("includes %v", f.includes)
	}
}

func TestParseRegistry(t *testing.T) {
	got, err := parseRegistry([]byte(`{"blocked_services":[{"id":"a","rules":[
		"||A.example^","||*.wild.example^","||wild*.example^","plain.example","||open.example","||mod.example^$important"
	]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := (names{"a.example": true}); len(got) != 1 || !maps.Equal(got["a"], want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, bad := range []string{``, `<html>`, `{}`} {
		if _, err := parseRegistry([]byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// serve answers with these files by path, 404 for any other.
func serve(t *testing.T, files map[string]string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/"
}

func listFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "services.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const testList = `[
	{"id":"first","name":"First","group":"social","hosts":["first.example","old.example"],
		"exact":["first.akamaized.net","gone.akamaized.net"]},
	{"id":"chatgpt","name":"Mapped","group":"ai","hosts":["mapped.example"]},
	{"id":"nowhere","name":"Nowhere","group":"other","hosts":["nowhere.example"]}
]`

func TestDrift(t *testing.T) {
	base := serve(t, map[string]string{
		"/first": "include:second\nfirst.example\nfull:www.first.example\nfull:first.akamaized.net\n" +
			"new.example\nfull:new.akamaized.net\n",
		"/second":   "include:first\nsecond.example\nx1.cloudfront.net\n", // a cycle
		"/openai":   "mapped.example\n",
		"/registry": `{"blocked_services":[{"id":"first","rules":["||old.example^","||third.example^"]}]}`,
	})
	const first = `first (First)
  missing (v2fly):
    new.akamaized.net (shared, exact only)
    new.example
    second.example
    x1.cloudfront.net (shared, exact only)
`
	for _, tc := range []struct {
		name string
		cfg  config
		want string
	}{
		{"all", config{}, first + `  only ours:
    gone.akamaized.net
    old.example

nowhere (Nowhere)
  not in source (v2fly)

`},
		{"one, with a registry", config{registry: base + "registry", ids: []string{"first"}}, first + `  missing (registry):
    third.example
  only ours:
    gone.akamaized.net

`},
		{"no difference", config{ids: []string{"chatgpt"}}, ""},
		{"in one source only", config{registry: base + "registry", ids: []string{"chatgpt"}}, `chatgpt (Mapped)
  not in source (registry)

`},
	} {
		tc.cfg.list, tc.cfg.v2fly = listFile(t, testList), base
		var out strings.Builder
		if err := drift(tc.cfg, &out); err != nil || out.String() != tc.want {
			t.Errorf("%s: %v, got\n%s\nwant\n%s", tc.name, err, out.String(), tc.want)
		}
	}
}

func TestDrift_errors(t *testing.T) {
	base := serve(t, map[string]string{"/first": "include:missing\n"})
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "broken", http.StatusInternalServerError)
	}))
	t.Cleanup(broken.Close)
	good := listFile(t, testList)
	for name, cfg := range map[string]config{
		"unreachable":          {list: good, v2fly: closed.URL + "/"},
		"status 500":           {list: good, v2fly: broken.URL + "/"},
		"included file is 404": {list: good, v2fly: base, ids: []string{"first"}},
		"registry is 404":      {list: good, v2fly: base, registry: base + "registry", ids: []string{"chatgpt"}},
		"unknown id":           {list: good, v2fly: base, ids: []string{"unknown"}},
		"no list":              {list: good + ".missing", v2fly: base},
		"bad list":             {list: listFile(t, "{"), v2fly: base},
	} {
		var out strings.Builder
		if err := drift(cfg, &out); err == nil || out.Len() > 0 {
			t.Errorf("%s: %v, wrote %q", name, err, out.String())
		}
	}
}

func TestParseArgs(t *testing.T) {
	cfg, err := parseArgs([]string{"-registry", "http://a.example/", "-resolve", "2001:db8::1", "tiktok", "vk"})
	if err != nil || cfg.registry != "http://a.example/" || cfg.resolver != "[2001:db8::1]:53" || len(cfg.ids) != 2 {
		t.Errorf("%+v, %v", cfg, err)
	}
	if _, err := parseArgs([]string{"-resolve", "dns.example"}); err == nil {
		t.Error("a resolver by name was accepted")
	}
}

// resolver answers by the first label of a name.
func resolver(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg).SetReply(r)
		q := r.Question[0]
		label, _, _ := strings.Cut(q.Name, ".")
		head := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 60}
		switch {
		case label == "gone":
			m.Rcode = dns.RcodeNameError
		case label == "broken", label == "half" && q.Qtype == dns.TypeAAAA:
			m.Rcode = dns.RcodeServerFailure
		case label == "real" && q.Qtype == dns.TypeA:
			m.Answer = []dns.RR{&dns.A{Hdr: head, A: net.IPv4(192, 0, 2, 1)}}
		case label == "six" && q.Qtype == dns.TypeAAAA:
			m.Answer = []dns.RR{&dns.AAAA{Hdr: head, AAAA: net.ParseIP("2001:db8::1")}}
		case label == "filtered" && q.Qtype == dns.TypeA:
			m.Answer = []dns.RR{&dns.A{Hdr: head, A: net.IPv4zero}}
		case label == "filtered6" && q.Qtype == dns.TypeAAAA:
			m.Answer = []dns.RR{&dns.AAAA{Hdr: head, AAAA: net.IPv6zero}}
		}
		_ = w.WriteMsg(m)
	})}
	// The socket is open already: a query sent before the server reads waits in it.
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = pc.Close() })
	return pc.LocalAddr().String()
}

func TestDrift_resolve(t *testing.T) {
	cfg := config{
		list: listFile(t, `[{"id":"first","name":"First","hosts":["real.example","six.example","gone.example",
			"empty.example","filtered.example","filtered6.example","broken.example","half.example"]}]`),
		v2fly:    serve(t, nil),
		resolver: resolver(t),
	}
	const want = `first (First)
  not in source (v2fly)
  resolver:
    broken.example: no answer: SERVFAIL
    empty.example: does not resolve (no address)
    filtered.example: answered 0.0.0.0, filtered on the way?
    filtered6.example: answered ::, filtered on the way?
    gone.example: does not resolve (NXDOMAIN)
    half.example: no answer: SERVFAIL
`
	var out strings.Builder
	if err := drift(cfg, &out); err != nil || strings.TrimSuffix(out.String(), "\n") != want {
		t.Errorf("%v, got\n%s\nwant\n%s", err, out.String(), want)
	}
}

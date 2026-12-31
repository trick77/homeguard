// Command drift reports how internal/services/services.json differs from public lists of the services' domains. It
// changes nothing: the list is kept by hand. Run it from backend/, without ids for every service:
//
//	go run ./internal/services/drift [-registry <url>] [-resolve <ip>] [id ...]
package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/services"
)

const (
	list = "internal/services/services.json"

	v2flyBase = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"

	// Queries at a time: more, and a home's resolver starts to drop them.
	parallel = 16
)

//go:embed sources.json
var sourcesFile []byte

// errNotFound is a file the source does not have.
var errNotFound = errors.New("not found")

type entry struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Hosts []string `json:"hosts"` // each with everything below it
	Exact []string `json:"exact"` // the name alone
}

// mapping is what the sources call a service; what is empty goes by our id.
type mapping struct {
	V2fly    []string `json:"v2fly"`
	Registry string   `json:"registry"`
}

type config struct {
	list     string // path
	v2fly    string // base URL
	registry string // URL, "" for none
	resolver string // address and port, "" for none
	ids      []string
}

func main() {
	log.SetFlags(0)
	if err := run(os.Args[1:], os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func run(args []string, out io.Writer) error {
	cfg, err := parseArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	return drift(cfg, out)
}

func parseArgs(args []string) (config, error) {
	cfg := config{list: list, v2fly: v2flyBase}
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	fs.StringVar(&cfg.registry, "registry", "", "`URL` of a registry of services in JSON, a second source")
	resolver := fs.String("resolve", "", "`IP` of a resolver to look up every name of ours with")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if *resolver != "" {
		ip, err := netip.ParseAddr(*resolver)
		if err != nil {
			return config{}, fmt.Errorf("-resolve: %w", err)
		}
		cfg.resolver = netip.AddrPortFrom(ip, 53).String()
	}
	cfg.ids = fs.Args()
	return cfg, nil
}

func drift(cfg config, out io.Writer) error {
	entries, err := load(cfg.list, cfg.ids)
	if err != nil {
		return err
	}
	sources, err := open(cfg)
	if err != nil {
		return err
	}
	var answers map[string]string
	if cfg.resolver != "" {
		answers = resolve(cfg.resolver, entries)
	}
	var text bytes.Buffer
	for _, e := range entries {
		if err := report(&text, e, sources, answers); err != nil {
			return fmt.Errorf("%s: %w", e.ID, err)
		}
	}
	_, err = out.Write(text.Bytes())
	return err
}

// load reads the services with these ids, all for none.
func load(path string, ids []string) ([]entry, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // a checked-in data file
	if err != nil {
		return nil, err
	}
	var all []entry
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(ids) == 0 {
		return all, nil
	}
	for _, id := range ids {
		if !slices.ContainsFunc(all, func(e entry) bool { return e.ID == id }) {
			return nil, fmt.Errorf("unknown service %q", id)
		}
	}
	return slices.DeleteFunc(all, func(e entry) bool { return !slices.Contains(ids, e.ID) }), nil
}

// names are domains, true for one with everything below it, false for the name alone.
type names map[string]bool

func (n names) add(name string, below bool) {
	name = filter.Normalize(name)
	if filter.ValidName(name) {
		n[name] = n[name] || below
	}
}

func (n names) cover(name string) bool {
	if _, ok := n[name]; ok {
		return true
	}
	for _, up, ok := strings.Cut(name, "."); ok; _, up, ok = strings.Cut(up, ".") {
		if n[up] {
			return true
		}
	}
	return false
}

func (e entry) names() names {
	n := names{}
	for _, h := range e.Hosts {
		n.add(h, true)
	}
	for _, x := range e.Exact {
		n.add(x, false)
	}
	return n
}

type source struct {
	name string
	// of returns a service's names, errNotFound when the source does not know it.
	of func(id string) (names, error)
}

func open(cfg config) ([]source, error) {
	var mapped map[string]mapping
	if err := json.Unmarshal(sourcesFile, &mapped); err != nil {
		return nil, fmt.Errorf("sources.json: %w", err)
	}
	v := &v2fly{base: cfg.v2fly, files: map[string]file{}}
	out := []source{{"v2fly", func(id string) (names, error) {
		if m := mapped[id].V2fly; len(m) > 0 {
			return v.names(m)
		}
		return v.names([]string{id})
	}}}
	if cfg.registry == "" {
		return out, nil
	}
	registry, err := openRegistry(cfg.registry)
	if err != nil {
		return nil, err
	}
	return append(out, source{"registry", func(id string) (names, error) {
		if m := mapped[id].Registry; m != "" {
			id = m
		}
		if n, ok := registry[id]; ok {
			return n, nil
		}
		return nil, errNotFound
	}}), nil
}

var client = &http.Client{Timeout: time.Minute}

func get(url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", url, errNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	return raw, nil
}

// v2fly reads the files of v2fly's domain list, each one once.
type v2fly struct {
	base  string
	files map[string]file
}

type file struct {
	names    names
	includes []string
}

// names returns what these files hold together; one that is missing is skipped as long as there is another.
func (v *v2fly) names(files []string) (names, error) {
	out, seen, found := names{}, map[string]bool{}, false
	for _, name := range files {
		if _, err := v.file(name); errors.Is(err, errNotFound) {
			continue
		}
		if err := v.collect(name, out, seen); err != nil {
			return nil, err
		}
		found = true
	}
	if !found {
		return nil, errNotFound
	}
	return out, nil
}

func (v *v2fly) collect(name string, out names, seen map[string]bool) error {
	if seen[name] {
		return nil
	}
	seen[name] = true
	f, err := v.file(name)
	if err != nil {
		return err
	}
	for n, below := range f.names {
		out.add(n, below)
	}
	for _, other := range f.includes {
		// Not errNotFound: the source has the service, but is broken.
		if err := v.collect(other, out, seen); err != nil {
			return fmt.Errorf("%s includes %s: %v", name, other, err) //nolint:errorlint // see above
		}
	}
	return nil
}

func (v *v2fly) file(name string) (file, error) {
	if f, ok := v.files[name]; ok {
		return f, nil
	}
	raw, err := get(v.base + name)
	if err != nil {
		return file{}, err
	}
	f, err := parseV2fly(bytes.NewReader(raw))
	if err != nil {
		return file{}, fmt.Errorf("%s: %w", name, err)
	}
	v.files[name] = f
	return f, nil
}

// parseV2fly reads lines of "type:value @attribute", a bare value being a domain. Ads are left out, as are regular
// expressions and keywords: no name to compare.
func parseV2fly(r io.Reader) (file, error) {
	f := file{names: names{}}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) == 0 || slices.Contains(fields[1:], "@ads") {
			continue
		}
		kind, value, typed := strings.Cut(fields[0], ":")
		if !typed {
			kind, value = "domain", fields[0]
		}
		switch kind {
		case "domain":
			f.names.add(value, true)
		case "full":
			f.names.add(value, false)
		case "include":
			f.includes = append(f.includes, value)
		}
	}
	return f, sc.Err()
}

func openRegistry(url string) (map[string]names, error) {
	raw, err := get(url)
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	registry, err := parseRegistry(raw)
	if err != nil {
		return nil, fmt.Errorf("registry: %s: %w", url, err)
	}
	return registry, nil
}

// parseRegistry returns the names by the registry's ids. Only rules "||name^" count.
func parseRegistry(raw []byte) (map[string]names, error) {
	var doc struct {
		Services []struct {
			ID    string   `json:"id"`
			Rules []string `json:"rules"`
		} `json:"blocked_services"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Services) == 0 {
		return nil, errors.New("no services in it")
	}
	out := map[string]names{}
	for _, s := range doc.Services {
		n := names{}
		for _, rule := range s.Rules {
			body, start := strings.CutPrefix(rule, "||")
			// A wildcard is no valid name.
			if name, end := strings.CutSuffix(body, "^"); start && end {
				n.add(name, true)
			}
		}
		out[s.ID] = n
	}
	return out, nil
}

// report writes the block of one service, nothing when there is nothing to say.
func report(w io.Writer, e entry, sources []source, answers map[string]string) error {
	ours := e.names()
	theirs := names{}
	known := false
	var body strings.Builder
	for _, s := range sources {
		n, err := s.of(e.ID)
		if errors.Is(err, errNotFound) {
			fmt.Fprintf(&body, "  not in source (%s)\n", s.name)
			continue
		}
		if err != nil {
			return err
		}
		known = true
		section(&body, "missing ("+s.name+")", missing(ours, n))
		for name, below := range n {
			theirs.add(name, below)
		}
	}
	// No source knows the service: then all of it is only ours, which says nothing.
	if known {
		section(&body, "only ours", uncovered(theirs, ours))
	}
	section(&body, "resolver", verdicts(ours, answers))
	if body.Len() == 0 {
		return nil
	}
	_, err := fmt.Fprintf(w, "%s (%s)\n%s\n", e.ID, e.Name, body.String())
	return err
}

func section(b *strings.Builder, title string, lines []string) {
	if len(lines) == 0 {
		return
	}
	b.WriteString("  " + title + ":\n")
	for _, l := range lines {
		b.WriteString("    " + l + "\n")
	}
}

// uncovered returns those of n that by does not cover, sorted.
func uncovered(by, n names) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(n)) {
		if !by.cover(name) {
			out = append(out, name)
		}
	}
	return out
}

func missing(ours, theirs names) []string {
	out := uncovered(ours, theirs)
	for i, name := range out {
		if shared(name) {
			out[i] += " (shared, exact only)"
		}
	}
	return out
}

// shared reports whether name is a shared domain or below one. Not by the registrable domain: the public suffix list
// has the CDNs' own (cloudfront.net), so a name right below one would be registrable itself.
func shared(name string) bool {
	for up, ok := name, true; ok; _, up, ok = strings.Cut(up, ".") {
		if services.Shared(up) {
			return true
		}
	}
	return false
}

func verdicts(ours names, answers map[string]string) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(ours)) {
		if v := answers[name]; v != "" {
			out = append(out, name+": "+v)
		}
	}
	return out
}

// resolve asks the resolver for every name and returns what is wrong with them, "" for nothing.
func resolve(resolver string, entries []entry) map[string]string {
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		out   = map[string]string{}
		slots = make(chan struct{}, parallel)
	)
	for _, e := range entries {
		for name := range e.names() {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				v := verdict(resolver, name)
				mu.Lock()
				defer mu.Unlock()
				out[name] = v
			})
		}
	}
	wg.Wait()
	return out
}

func verdict(resolver, name string) string {
	var addrs []netip.Addr
	var failed error
	gone := false
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m, err := ask(resolver, name, qtype)
		if err != nil {
			failed = err
			continue
		}
		gone = gone || m.Rcode == dns.RcodeNameError
		addrs = append(addrs, addresses(m)...)
	}
	switch {
	case slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !a.IsUnspecified() }):
		return ""
	case len(addrs) > 0:
		return "answered " + addrs[0].String() + ", filtered on the way?"
	case failed != nil:
		return "no answer: " + failed.Error()
	case gone:
		return "does not resolve (NXDOMAIN)"
	default:
		return "does not resolve (no address)" // names below it may
	}
}

// ask returns an answer that says something: NOERROR or NXDOMAIN.
func ask(resolver, name string, qtype uint16) (*dns.Msg, error) {
	q := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
	c := &dns.Client{Timeout: 5 * time.Second}
	m, _, err := c.Exchange(q, resolver)
	if err == nil && m.Truncated {
		c.Net = "tcp"
		m, _, err = c.Exchange(q, resolver)
	}
	if err != nil {
		if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
			return nil, errors.New("timeout")
		}
		// Without the addresses: the port is another one each time.
		if oe, ok := errors.AsType[*net.OpError](err); ok {
			return nil, oe.Err
		}
		return nil, err
	}
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return nil, errors.New(dns.RcodeToString[m.Rcode])
	}
	return m, nil
}

func addresses(m *dns.Msg) []netip.Addr {
	var out []netip.Addr
	for _, rr := range m.Answer {
		var ip net.IP
		switch rr := rr.(type) {
		case *dns.A:
			ip = rr.A
		case *dns.AAAA:
			ip = rr.AAAA
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out
}

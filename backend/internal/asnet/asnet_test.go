package asnet

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const networks = `[
	{"asn":64500,"metadata":{"handle":"EXAMPLE","description":"Example\n\tHosting <b>Ltd.</b>","countryCode":"CH",
		"country":"Switzerland","category":"hosting","networkRole":"stub","registered":"2026-10-02"},
	 "stats":{"ipv4":{"prefixesAggregated":2,"totalAddresses":512},"ipv6":{"prefixesAggregated":1,"totalAddresses":null},
		"connectivity":{"providers":6,"providerAsns":[64501,64502,64503,64504,64505,64506],"customers":3,"peers":9}}},
	{"asn":64501,"metadata":{"handle":"TRANSIT","description":null,"countryCode":null,"category":null},
	 "stats":{"ipv4":{"prefixesAggregated":1,"totalAddresses":4096},"ipv6":null,"connectivity":null}},
	{"asn":64502,"metadata":{"handle":null},"stats":null}
]`

// archive packs files by name, as ipverse does.
func archive(t *testing.T, files map[string]string) string {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func blocks(t *testing.T) string {
	t.Helper()
	return archive(t, map[string]string{
		"as/64500/aggregated.json": `{"asn":64500,"metadata":{"handle":"x"},
			"prefixes":{"ipv4":["203.0.113.0/24","198.51.100.0/25"],"ipv6":["2001:db8:1::/48"]}}`,
		"as/64501/aggregated.json":     `{"asn":64501,"prefixes":{"ipv4":["203.0.112.0/20","198.51.100.0/25","0.0.0.0/0"],"ipv6":[]}}`,
		"as/64510/aggregated.json":     `{"asn":64510,"prefixes":{"ipv4":["192.0.2.0/24"],"ipv6":[]}}`,
		"as/64511/aggregated.json":     `{"asn":64511,"prefixes":{"ipv4":[],"ipv6":[]}}`,
		"as/64500/ipv4-aggregated.txt": "203.0.113.0/24\n",
	})
}

// publisher answers with what is in files by URL, 404 for the rest.
type publisher struct {
	mu    sync.Mutex // guards what follows
	files map[string]string
	calls int
}

// asked returns how many requests came since it was called last.
func (p *publisher) asked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.calls
	p.calls = 0
	return n
}

func (p *publisher) publish(files map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.files = files
}

func (p *publisher) RoundTrip(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	body, ok := p.files[r.URL.String()]
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

const (
	networksURL = "https://files.example/as.json"
	blocksURL   = "https://files.example/blocks.tar.gz"
)

func newService(dir string, p *publisher) *Service {
	return New(Options{
		Dir: dir, HTTP: &http.Client{Transport: p}, Log: slog.New(slog.DiscardHandler),
		BlocksURL: blocksURL, NetworksURL: networksURL,
	})
}

func downloaded(t *testing.T) *Service {
	t.Helper()
	dir := t.TempDir()
	s := newService(dir, &publisher{files: map[string]string{networksURL: networks, blocksURL: blocks(t)}})
	if err := s.refresh(t.Context(), filepath.Join(dir, fileName)); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFind(t *testing.T) {
	s := downloaded(t)
	got, err := s.Find([]string{
		"203.0.113.7", "203.0.113.7", "203.0.112.9", "198.51.100.1", "198.51.100.200", "192.0.2.1", "2001:db8:1::5", "2001:db8:2::5",
		"8.8.8.8", "", "nonsense",
	})
	if err != nil {
		t.Fatal(err)
	}
	example := Network{ASN: 64500, Name: "Example Hosting <b>Ltd.</b>", Country: "CH"}
	both := example
	both.Shared = true
	want := map[string]Network{
		"203.0.113.7":   example, // the smaller one of two
		"203.0.112.9":   {ASN: 64501, Name: "TRANSIT"},
		"198.51.100.1":  both,
		"192.0.2.1":     {ASN: 64510}, // not in the other file
		"2001:db8:1::5": example,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("networks = %+v, want %+v", got, want)
	}
}

func TestDetails(t *testing.T) {
	s := downloaded(t)
	got, ok, err := s.Details(netip.MustParseAddr("::ffff:203.0.113.7"))
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	want := Details{
		Network: Network{ASN: 64500, Name: "Example Hosting <b>Ltd.</b>", Country: "CH"}, Prefix: "203.0.113.0/24",
		Handle: "EXAMPLE", CountryName: "Switzerland", Category: "hosting", Role: "stub", Registered: "2026-10-02",
		Connected: true, IPv4: 512, IPv4Blocks: 2, IPv6Blocks: 1,
		Providers:   []Provider{{64501, "TRANSIT"}, {64502, ""}, {64503, ""}, {64504, ""}},
		ProviderNum: 6, Customers: 3, Peers: 9,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("details = %+v\nwant %+v", got, want)
	}
	// Its size is known, its connections are not.
	if got, ok, err := s.Details(netip.MustParseAddr("203.0.112.9")); !ok || err != nil || got.Connected || got.IPv4 != 4096 {
		t.Errorf("without connections: %+v, %v, %v", got, ok, err)
	}
	if got, ok, err := s.Details(netip.MustParseAddr("8.8.8.8")); ok || err != nil {
		t.Errorf("an address in no network: %+v, %v", got, err)
	}
	if got, ok, err := s.Details(netip.Addr{}); ok || err != nil {
		t.Errorf("no address: %+v, %v", got, err)
	}
}

func TestNothingYet(t *testing.T) {
	s := newService(t.TempDir(), &publisher{})
	if got, err := s.Find([]string{"203.0.113.7"}); len(got) != 0 || err != nil {
		t.Errorf("networks = %v, %v", got, err)
	}
	if _, ok, err := s.Details(netip.MustParseAddr("203.0.113.7")); ok || err != nil {
		t.Errorf("details: %v, %v", ok, err)
	}
	if got := s.State(); got != (State{}) {
		t.Errorf("state = %+v", got)
	}
}

// What cannot be read whole never takes the place of what is there.
func TestRefresh_keepsTheLastGoodOne(t *testing.T) {
	good := blocks(t)
	for name, files := range map[string]map[string]string{
		"nothing there":       {},
		"half the networks":   {networksURL: networks[:len(networks)-2], blocksURL: good},
		"no array":            {networksURL: `{"error":"x"}`, blocksURL: good},
		"no networks":         {networksURL: `[]`, blocksURL: good},
		"blocks missing":      {networksURL: networks},
		"half the blocks":     {networksURL: networks, blocksURL: good[:len(good)/2]},
		"not packed":          {networksURL: networks, blocksURL: "hello"},
		"no prefixes":         {networksURL: networks, blocksURL: archive(t, map[string]string{"README": "x"})},
		"a prefix is not one": {networksURL: networks, blocksURL: archive(t, map[string]string{"a.json": `{"asn":1,"prefixes":{"ipv4":["x"]}}`})},
	} {
		t.Run(name, func(t *testing.T) {
			s := downloaded(t)
			s.opt.HTTP = &http.Client{Transport: &publisher{files: files}}
			path := filepath.Join(s.opt.Dir, fileName)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.refresh(t.Context(), path); err == nil {
				t.Fatal("no error")
			}
			if st := s.State(); st.LastError == "" || st.UpdatedAt.IsZero() {
				t.Errorf("state = %+v", st)
			}
			if got, err := s.Find([]string{"203.0.113.7"}); len(got) != 1 || err != nil {
				t.Errorf("networks = %v, %v", got, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Errorf("the kept file changed: %v", err)
			}
			if entries, err := os.ReadDir(s.opt.Dir); len(entries) != 1 || err != nil {
				t.Errorf("left behind: %v, %v", entries, err)
			}
		})
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{networksURL: networks, blocksURL: blocks(t)}
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(dir, fileName)
		p := &publisher{}
		// run starts a server and returns what stops it.
		run := func() (*Service, func()) {
			s := newService(dir, p)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { s.Run(ctx); close(done) }()
			synctest.Wait()
			return s, func() { cancel(); <-done }
		}
		s, stop := run()
		if n := p.asked(); n != 1 || s.State().LastError == "" {
			t.Fatalf("%d calls, state %+v", n, s.State())
		}
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		// After 1, 3, 7, 15, 31, 63, 127, 255 and 511 minutes, then every 6 hours.
		if n := p.asked(); n != 9+2 {
			t.Fatalf("after a day: %d calls", n)
		}
		p.publish(files)
		time.Sleep(maxRetry)
		synctest.Wait()
		if n := p.asked(); n != 2 || s.State().LastError != "" || s.State().UpdatedAt.IsZero() {
			t.Fatalf("after the retry: %d calls, state %+v", n, s.State())
		}
		stop()

		// The file has the time of the real clock, the bubble another one.
		if err := os.Chtimes(path, time.Now(), time.Now()); err != nil {
			t.Fatal(err)
		}
		s, stop = run()
		n := p.asked()
		if got, err := s.Find([]string{"203.0.113.7"}); n != 0 || len(got) != 1 || err != nil {
			t.Errorf("after a restart: %d calls, networks %v, %v", n, got, err)
		}
		time.Sleep(refreshEvery)
		synctest.Wait()
		if n := p.asked(); n != 2 {
			t.Errorf("after a week: %d calls", n)
		}
		stop()

		// Written while the clock was a year ahead.
		ahead := time.Now().AddDate(1, 0, 0)
		if err := os.Chtimes(path, ahead, ahead); err != nil {
			t.Fatal(err)
		}
		_, stop = run()
		if n := p.asked(); n != 2 {
			t.Errorf("with a file from the future: %d calls", n)
		}
		stop()

		if err := os.WriteFile(path, []byte("{broken\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		s, stop = run()
		n = p.asked()
		if got, err := s.Find([]string{"203.0.113.7"}); n != 2 || len(got) != 1 || err != nil {
			t.Errorf("after a broken file: %d calls, networks %v, %v", n, got, err)
		}
		stop()
	})
}

// The lines straddle the reads, and one is longer than the buffer.
func TestEachLine(t *testing.T) {
	var want []string
	for i := range 3000 {
		want = append(want, fmt.Sprint(i, strings.Repeat("x", i)))
	}
	want = append(want, strings.Repeat("y", 3<<20), "", "end")
	text := strings.Join(want, "\n") + "\n"
	var got []string
	err := eachLine(strings.NewReader(text), func(at int64, line []byte) error {
		if text[at:at+int64(len(line))] != string(line) {
			t.Fatalf("line %d does not start at %d", len(got), at)
		}
		got = append(got, string(line))
		return nil
	})
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%d lines, want %d, %v", len(got), len(want), err)
	}
	if err := eachLine(strings.NewReader("a\nhalf"), func(int64, []byte) error { return nil }); err == nil {
		t.Error("half a line is no error")
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		" a\r\n b\u202e\x00c ": "a b c", "\xff": "", strings.Repeat("ä", 201): strings.Repeat("ä", 200) + "…",
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}

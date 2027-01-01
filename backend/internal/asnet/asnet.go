// Package asnet tells which network (AS) a public address belongs to and what is known about that network, from two
// files ipverse publishes on GitHub. It asks nobody about an address, and says nothing about one: only whose network it
// is in.
package asnet

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// fileName holds what was downloaded last, a line per network, and not in the database: half a million rows would hold
	// up its one writer, and with it the query log and the incidents.
	fileName = "networks.jsonl"

	refreshEvery = 7 * 24 * time.Hour
	// After a failure, doubled with each further one: a router that starts has no connection yet, a broken file stays
	// broken for a while.
	firstRetry = time.Minute
	maxRetry   = 6 * time.Hour

	maxProviders = 4   // named of a network
	maxText      = 200 // characters
)

// ErrNone is for a question that cannot be answered before the first download. Its text is shown.
var ErrNone = errors.New("The networks are not downloaded yet, the settings say why.") //nolint:staticcheck,revive // a sentence for the UI

// Options configures a Service.
type Options struct {
	Dir  string // where the file is kept
	HTTP *http.Client
	Log  *slog.Logger
	// The two files, "" for those of ipverse.
	BlocksURL, NetworksURL string
}

// Network is whose an address is.
type Network struct {
	ASN     int64  `json:"asn"`
	Name    string `json:"name"`    // a stranger's text, "" for unknown
	Country string `json:"country"` // two letters, "" for unknown
	Shared  bool   `json:"shared"`  // other networks announce the same prefix, nobody can tell which one it is
}

// Details is all that is known about the network of an address. Texts are "" and numbers 0 for unknown.
type Details struct {
	Network
	Prefix      string     `json:"prefix"` // the smallest one around the address
	Handle      string     `json:"handle"`
	CountryName string     `json:"countryName"`
	Category    string     `json:"category"`    // business, hosting, isp, ...
	Role        string     `json:"role"`        // stub, tier1_transit, ...
	Registered  string     `json:"registered"`  // 2006-01-02
	IPv4        int64      `json:"ipv4"`        // addresses
	IPv4Blocks  int64      `json:"ipv4Blocks"`  // prefixes, adjacent ones as one
	IPv6Blocks  int64      `json:"ipv6Blocks"`  // as well
	Connected   bool       `json:"connected"`   // false: nothing is known about the figures below
	Providers   []Provider `json:"providers"`   // the first few
	ProviderNum int64      `json:"providerNum"` // all of them
	Customers   int64      `json:"customers"`
	Peers       int64      `json:"peers"`
}

// Provider is a network that connects another one.
type Provider struct {
	ASN  int64  `json:"asn"`
	Name string `json:"name"`
}

// State is how current the networks are.
type State struct {
	UpdatedAt time.Time // zero while there are none
	LastError string    // of the last download, "" when it went well
}

// Service knows the networks. Safe for concurrent use.
type Service struct {
	opt Options

	mu        sync.RWMutex // guards what follows; data is replaced, never changed
	data      *data
	lastError string
}

// New returns a Service that knows nothing until Run.
func New(o Options) *Service {
	o.BlocksURL = cmp.Or(o.BlocksURL, "https://github.com/ipverse/as-ip-blocks/releases/download/latest/as-ip-blocks.tar.gz")
	o.NetworksURL = cmp.Or(o.NetworksURL, "https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json")
	return &Service{opt: o}
}

// State returns how current the networks are.
func (s *Service) State() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := State{LastError: s.lastError}
	if s.data != nil {
		st.UpdatedAt = s.data.at
	}
	return st
}

// Run reads the kept file and downloads a new one when that is a week old, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	path := filepath.Join(s.opt.Dir, fileName)
	if d, err := open(path); err == nil {
		s.use(d)
	} else if !errors.Is(err, os.ErrNotExist) {
		s.opt.Log.Warn("reading the kept networks failed, they are downloaded again", "err", err)
	}
	retry := firstRetry
	for {
		wait := time.Until(s.State().UpdatedAt.Add(refreshEvery))
		if wait <= 0 || wait > refreshEvery { // or from the future: the clock was wrong back then
			if err := s.refresh(ctx, path); err == nil {
				wait, retry = refreshEvery, firstRetry
			} else {
				if ctx.Err() != nil {
					return
				}
				s.opt.Log.Warn("downloading the networks failed", "err", err, "retry_in", retry)
				wait, retry = retry, min(2*retry, maxRetry)
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// refresh downloads the networks. When that fails those known so far stay.
func (s *Service) refresh(ctx context.Context, path string) error {
	d, err := s.download(ctx, path)
	if err != nil {
		s.mu.Lock()
		s.lastError = err.Error()
		s.mu.Unlock()
		return err
	}
	s.use(d)
	s.opt.Log.Info("downloaded the networks", "networks", len(d.lines), "prefixes", d.prefixes.len())
	return nil
}

// use replaces the networks. The file of those before is closed once nobody reads it any more: the garbage collector
// does that.
func (s *Service) use(d *data) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data, s.lastError = d, ""
}

func (s *Service) current() *data {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data
}

// Find returns the networks of those of addrs that are in one. Without any networks it finds none. With an error, for a
// file that cannot be read any more, they come all the same, some with their number only.
func (s *Service) Find(addrs []string) (_ map[string]Network, failed error) {
	out := map[string]Network{}
	d := s.current()
	if d == nil {
		return out, nil
	}
	known := map[uint32]Network{} // a page of the log has the same few over and over
	for _, addr := range addrs {
		if _, ok := out[addr]; ok {
			continue
		}
		a, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		m, ok := d.prefixes.find(a)
		if !ok {
			continue
		}
		n, ok := known[m.asn]
		if !ok {
			r, err := d.record(m.asn)
			if err != nil {
				failed = err
			}
			n = r.network()
			known[m.asn] = n
		}
		n.Shared = m.shared
		out[addr] = n
	}
	return out, failed
}

// Details returns all about the network of an address, false for an address in none.
func (s *Service) Details(a netip.Addr) (Details, bool, error) {
	d := s.current()
	if d == nil {
		return Details{}, false, nil
	}
	m, ok := d.prefixes.find(a)
	if !ok {
		return Details{}, false, nil
	}
	r, err := d.record(m.asn)
	if err != nil {
		return Details{}, false, err
	}
	out := Details{
		Network: r.network(), Prefix: m.prefix.String(), Handle: r.Handle, CountryName: r.CountryName, Category: r.Category,
		Role: r.Role, Registered: r.Registered, Connected: r.Connected, IPv4: r.IPv4, IPv4Blocks: r.IPv4Blocks,
		IPv6Blocks: r.IPv6Blocks, Providers: []Provider{}, ProviderNum: r.ProviderNum, Customers: r.Customers, Peers: r.Peers,
	}
	out.Shared = m.shared
	for _, asn := range r.Providers {
		p, err := d.record(asn)
		if err != nil {
			return Details{}, false, err
		}
		out.Providers = append(out.Providers, Provider{ASN: int64(asn), Name: p.Name})
	}
	return out, true, nil
}

// record is a line of the file: a network, or the prefixes of one. A network's line comes before its prefixes' line, or
// there is none.
type record struct {
	ASN         uint32   `json:"asn"`
	Name        string   `json:"name,omitempty"`
	Handle      string   `json:"handle,omitempty"`
	Country     string   `json:"country,omitempty"`
	CountryName string   `json:"countryName,omitempty"`
	Category    string   `json:"category,omitempty"`
	Role        string   `json:"role,omitempty"`
	Registered  string   `json:"registered,omitempty"`
	Connected   bool     `json:"connected,omitempty"`
	IPv4        int64    `json:"ipv4,omitempty"`
	IPv4Blocks  int64    `json:"ipv4Blocks,omitempty"`
	IPv6Blocks  int64    `json:"ipv6Blocks,omitempty"`
	Providers   []uint32 `json:"providers,omitempty"`
	ProviderNum int64    `json:"providerNum,omitempty"`
	Customers   int64    `json:"customers,omitempty"`
	Peers       int64    `json:"peers,omitempty"`

	Prefixes []netip.Prefix `json:"prefixes,omitempty"`
}

func (r record) network() Network {
	return Network{ASN: int64(r.ASN), Name: r.Name, Country: r.Country}
}

// clean makes a stranger's text one short line.
func clean(s string) string {
	s = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(s, ""), func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " ")
	if r := []rune(s); len(r) > maxText {
		return string(r[:maxText]) + "…"
	}
	return s
}

// data is one file, opened, and where in it things are.
type data struct {
	at       time.Time
	file     *os.File
	lines    map[uint32]span
	prefixes table
}

type span struct {
	at  int64
	len int32
}

// record reads a network's line; one without has only its number.
func (d *data) record(asn uint32) (record, error) {
	r := record{ASN: asn}
	at, ok := d.lines[asn]
	if !ok {
		return r, nil
	}
	b := make([]byte, at.len)
	if _, err := d.file.ReadAt(b, at.at); err != nil {
		return r, fmt.Errorf("read a network: %w", err)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("read a network: %w", err)
	}
	return r, nil
}

// open reads the file at path, which stays open.
func open(path string) (_ *data, err error) {
	f, err := os.Open(path) //nolint:gosec // the owner names the directory
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	d := &data{at: info.ModTime(), file: f, lines: map[uint32]span{}}
	err = eachLine(f, func(at int64, line []byte) error {
		var r record
		if err := json.Unmarshal(line, &r); err != nil {
			return err
		}
		if len(r.Prefixes) == 0 {
			d.lines[r.ASN] = span{at: at, len: int32(len(line))} //nolint:gosec // a line is at most maxLine long
			return nil
		}
		for _, p := range r.Prefixes {
			if !p.IsValid() {
				return errors.New("a prefix is not valid")
			}
			d.prefixes.add(p, r.ASN)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", fileName, err)
	}
	if len(d.lines) == 0 || d.prefixes.len() == 0 {
		return nil, fmt.Errorf("read %s: it has no networks or no prefixes", fileName)
	}
	d.prefixes.sort()
	return d, nil
}

const maxLine = 16 << 20

// eachLine calls use with every line of r and where it starts. The line is valid until use returns.
func eachLine(r io.Reader, use func(at int64, line []byte) error) error {
	var (
		buf = make([]byte, 0, 1<<20)
		at  int64
	)
	for {
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		done := 0
		for {
			end := bytes.IndexByte(buf[done:], '\n')
			if end < 0 {
				break
			}
			if err := use(at, buf[done:done+end]); err != nil {
				return err
			}
			done += end + 1
			at += int64(end) + 1
		}
		buf = buf[:copy(buf, buf[done:])]
		switch {
		case errors.Is(err, io.EOF):
			if len(buf) > 0 {
				return io.ErrUnexpectedEOF
			}
			return nil
		case err != nil:
			return err
		case len(buf) == cap(buf):
			if len(buf) >= maxLine {
				return errors.New("a line is too long")
			}
			buf = slices.Grow(buf, len(buf))
		}
	}
}

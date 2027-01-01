package asnet

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	downloadTimeout = 15 * time.Minute
	// Far above what the files have today, 73 and 400 MB unpacked with tar's padding: a broken one must not fill the disk.
	maxNetworks = 512 << 20
	maxBlocks   = 2 << 30
)

// published is a network in as.json. Fields are null for unknown.
type published struct {
	ASN      uint32 `json:"asn"`
	Metadata struct {
		Handle      string `json:"handle"`
		Description string `json:"description"`
		CountryCode string `json:"countryCode"`
		Country     string `json:"country"`
		Category    string `json:"category"`
		NetworkRole string `json:"networkRole"`
		Registered  string `json:"registered"`
	} `json:"metadata"`
	Stats *struct {
		IPv4 struct {
			PrefixesAggregated int64 `json:"prefixesAggregated"`
			TotalAddresses     int64 `json:"totalAddresses"`
		} `json:"ipv4"`
		IPv6 struct {
			PrefixesAggregated int64 `json:"prefixesAggregated"`
		} `json:"ipv6"`
		Connectivity *struct {
			Providers    int64    `json:"providers"`
			ProviderASNs []uint32 `json:"providerAsns"`
			Customers    int64    `json:"customers"`
			Peers        int64    `json:"peers"`
		} `json:"connectivity"`
	} `json:"stats"`
}

func (p published) record() record {
	m := p.Metadata
	r := record{
		ASN: p.ASN, Name: clean(m.Description), Handle: clean(m.Handle), Country: clean(m.CountryCode),
		CountryName: clean(m.Country), Category: clean(m.Category), Role: clean(m.NetworkRole), Registered: clean(m.Registered),
	}
	if r.Name == "" {
		r.Name = r.Handle
	}
	if s := p.Stats; s != nil {
		r.IPv4, r.IPv4Blocks, r.IPv6Blocks = s.IPv4.TotalAddresses, s.IPv4.PrefixesAggregated, s.IPv6.PrefixesAggregated
		if c := s.Connectivity; c != nil {
			r.Connected = true
			r.Providers, r.ProviderNum = c.ProviderASNs[:min(len(c.ProviderASNs), maxProviders)], c.Providers
			r.Customers, r.Peers = c.Customers, c.Peers
		}
	}
	return r
}

// announced is a network's file in the archive of address blocks.
type announced struct {
	ASN      uint32 `json:"asn"`
	Prefixes struct {
		IPv4 []netip.Prefix `json:"ipv4"`
		IPv6 []netip.Prefix `json:"ipv6"`
	} `json:"prefixes"`
}

// download writes both files into the one at path and opens it. That one is replaced only by a complete one that can be
// read.
func (s *Service) download(ctx context.Context, path string) (_ *data, err error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	// One name: what a crash left behind is overwritten.
	f, err := os.Create(path + ".new") //nolint:gosec // the owner names the directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(f.Name()) }() // gone already when all went well
	defer func() { _ = f.Close() }()
	w := bufio.NewWriter(f)
	lines := json.NewEncoder(w)
	if err := s.get(ctx, s.opt.NetworksURL, maxNetworks, func(r io.Reader) error { return readNetworks(r, lines) }); err != nil {
		return nil, fmt.Errorf("networks: %w", err)
	}
	if err := s.get(ctx, s.opt.BlocksURL, maxBlocks, func(r io.Reader) error { return readBlocks(r, lines) }); err != nil {
		return nil, fmt.Errorf("address blocks: %w", err)
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	d, err := open(f.Name())
	if err != nil {
		return nil, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		_ = d.file.Close()
		return nil, err
	}
	return d, nil
}

func (s *Service) get(ctx context.Context, url string, limit int64, use func(io.Reader) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := s.opt.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answered with status %d", resp.StatusCode)
	}
	return use(io.LimitReader(resp.Body, limit))
}

// readNetworks turns as.json, an array, into lines, one network at a time: it is too large to hold.
func readNetworks(r io.Reader, lines *json.Encoder) error {
	d := json.NewDecoder(bufio.NewReader(r))
	if t, err := d.Token(); err != nil {
		return err
	} else if t != json.Delim('[') {
		return errors.New("not a JSON array")
	}
	for d.More() {
		var p published
		if err := d.Decode(&p); err != nil {
			return err
		}
		if err := lines.Encode(p.record()); err != nil {
			return err
		}
	}
	_, err := d.Token() // the end, missing in half a file
	return err
}

// readBlocks turns the archive's JSON files, one per network, into lines.
func readBlocks(r io.Reader, lines *json.Encoder) error {
	z, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	t := tar.NewReader(io.LimitReader(z, maxBlocks))
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".json") {
			continue
		}
		var a announced
		if err := json.NewDecoder(io.LimitReader(t, maxLine)).Decode(&a); err != nil {
			return fmt.Errorf("%q: %w", h.Name, err)
		}
		prefixes := append(a.Prefixes.IPv4, a.Prefixes.IPv6...)
		if len(prefixes) == 0 {
			continue
		}
		if err := lines.Encode(record{ASN: a.ASN, Prefixes: prefixes}); err != nil {
			return err
		}
	}
}

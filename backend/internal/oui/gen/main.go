// Command gen downloads the IEEE MA-L registry and writes it as
// internal/oui/oui.txt. Run it from backend/:
//
//	go run ./internal/oui/gen
package main

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	source = "https://standards-oui.ieee.org/oui/oui.csv"
	target = "internal/oui/oui.txt"

	// The site refuses Go's default User-Agent.
	userAgent = "Mozilla/5.0 (compatible; oui-gen)"

	maxName = 64
	// The registry has well over 30000 entries: fewer means a cut-off
	// download or an error page, which must not replace a good copy.
	minEntries = 30000
)

var assignment = regexp.MustCompile(`^[0-9A-F]{6}$`)

func main() {
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	names, err := download()
	if err != nil {
		return err
	}
	if len(names) < minEntries {
		return fmt.Errorf("only %d entries, expected at least %d: %s left as it is", len(names), minEntries, target)
	}
	text := render(names)
	if err := os.WriteFile(target, []byte(text), 0o644); err != nil { //nolint:gosec // a checked-in data file, read by everyone
		return err
	}
	log.Printf("%s: %d entries, %d bytes", target, len(names), len(text))
	return nil
}

func download() (map[string]string, error) {
	req, err := http.NewRequest(http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", source, resp.Status)
	}
	return parse(resp.Body)
}

// parse reads the columns Registry, Assignment, Organization Name,
// Organization Address into names by prefix.
func parse(r io.Reader) (map[string]string, error) {
	names := make(map[string]string)
	cr := csv.NewReader(r)
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, fmt.Errorf("parse the registry: %w", err)
		}
		if len(rec) < 3 || rec[0] != "MA-L" { // the header too
			continue
		}
		prefix := strings.ToUpper(strings.TrimSpace(rec[1]))
		if !assignment.MatchString(prefix) {
			return nil, fmt.Errorf("parse the registry: bad assignment %q", rec[1])
		}
		name := clean(rec[2])
		// Neither names a vendor: the first is a block split up among small
		// ones, the second an owner who wants to stay unnamed.
		if name == "" || strings.EqualFold(name, "IEEE Registration Authority") || strings.EqualFold(name, "Private") {
			continue
		}
		// A few old prefixes are listed more than once: the first one stays.
		if _, dup := names[prefix]; !dup {
			names[prefix] = name
		}
	}
}

func clean(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && !unicode.IsSpace(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, ""))
	name = strings.Join(strings.Fields(name), " ")
	if runes := []rune(name); len(runes) > maxName {
		name = strings.TrimSpace(string(runes[:maxName]))
	}
	return name
}

func render(names map[string]string) string {
	prefixes := make([]string, 0, len(names))
	for p := range names {
		prefixes = append(prefixes, p)
	}
	slices.Sort(prefixes)
	var b strings.Builder
	for _, p := range prefixes {
		b.WriteString(p + "\t" + names[p] + "\n")
	}
	return b.String()
}

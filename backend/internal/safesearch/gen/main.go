// Command gen downloads the list of Google's country domains and writes it as
// internal/safesearch/google_domains.txt. Run it from backend/:
//
//	go run ./internal/safesearch/gen
package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	source = "https://www.google.com/supported_domains"
	target = "internal/safesearch/google_domains.txt"

	header = "# Google's search domains, from " + source + "\n" +
		"# Generated, from backend/: go run ./internal/safesearch/gen\n"

	// The list has 187 domains: far fewer means a cut-off download, which must
	// not replace a good copy.
	minDomains = 150
)

var domain = regexp.MustCompile(`^\.google(\.[a-z0-9-]+)+$`)

func main() {
	log.SetFlags(0)
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	domains, err := download()
	if err != nil {
		return err
	}
	if len(domains) < minDomains {
		return fmt.Errorf("only %d domains, expected at least %d: %s left as it is", len(domains), minDomains, target)
	}
	text := header + strings.Join(domains, "\n") + "\n"
	if err := os.WriteFile(target, []byte(text), 0o644); err != nil { //nolint:gosec // a checked-in data file, read by everyone
		return err
	}
	log.Printf("%s: %d domains", target, len(domains))
	return nil
}

func download() ([]string, error) {
	client := &http.Client{Timeout: time.Minute}
	resp, err := client.Get(source)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", source, resp.Status)
	}
	return parse(resp.Body)
}

func parse(r io.Reader) ([]string, error) {
	var domains []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if !domain.MatchString(sc.Text()) {
			return nil, fmt.Errorf("parse the domains: bad line %q", sc.Text())
		}
		domains = append(domains, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parse the domains: %w", err)
	}
	return domains, nil
}

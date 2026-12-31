// Package safesearch knows which names a provider wants answered with another
// one to enforce its safe search, and the search engines without such a name,
// which are blocked instead.
//
// Only names a provider documents are redirected. Refresh Google's country
// domains, from backend/:
//
//	go run ./internal/safesearch/gen
package safesearch

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
	"sync"
)

//go:embed providers.json
var providersFile []byte

// googleDomains holds one ".google.<tld>" per line, below a # header.
//
//go:embed google_domains.txt
var googleDomains string

// The levels of YouTube's restricted mode.
const (
	YouTubeOff      = ""
	YouTubeModerate = "moderate"
	YouTubeStrict   = "strict"
)

const youTubeName = "YouTube"

// Choice is what a policy enforces.
type Choice struct {
	Search  bool
	YouTube string // a YouTube level
}

// Catalogue is what the package knows, for display.
type Catalogue struct {
	Enforced []string // search providers, in file order
	YouTube  []string // the redirected YouTube names
	Blocked  []string // domains, each with everything below it
}

type provider struct {
	Name          string   `json:"name"`
	Target        string   `json:"target"`
	Names         []string `json:"names"`
	GoogleDomains bool     `json:"googleDomains"` // the names come from google_domains.txt
}

type data struct {
	Search  []provider `json:"search"`
	YouTube struct {
		Names    []string `json:"names"`
		Strict   string   `json:"strict"`
		Moderate string   `json:"moderate"`
	} `json:"youtube"`
	Blocked []string `json:"blocked"`

	above map[string]bool // see Redirected
}

var parsed = sync.OnceValue(func() data {
	var d data
	if err := json.Unmarshal(providersFile, &d); err != nil {
		panic("providers.json: " + err.Error())
	}
	for i := range d.Search {
		if d.Search[i].GoogleDomains {
			d.Search[i].Names = googleNames(googleDomains)
		}
	}
	names := append([]string{d.YouTube.Strict, d.YouTube.Moderate}, d.YouTube.Names...)
	for _, p := range d.Search {
		names = append(append(names, p.Target), p.Names...)
	}
	d.above = make(map[string]bool)
	for _, n := range names {
		for ok := true; ok; _, n, ok = strings.Cut(n, ".") {
			d.above[n] = true
		}
	}
	return d
})

func googleNames(text string) []string {
	var names []string
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, ".google.") {
			panic("google_domains.txt: bad line " + line)
		}
		names = append(names, "www"+line)
	}
	return names
}

// ValidYouTube reports whether level is one of the YouTube levels.
func ValidYouTube(level string) bool {
	return level == YouTubeOff || level == YouTubeModerate || level == YouTubeStrict
}

// Redirects maps each name to answer differently to the name that answers for
// it. Names are exact, lower case and without a trailing dot; the map is the
// caller's.
func Redirects(c Choice) map[string]string {
	d := parsed()
	m := make(map[string]string)
	if c.Search {
		for _, p := range d.Search {
			for _, n := range p.Names {
				m[n] = p.Target
			}
		}
	}
	var target string
	switch c.YouTube {
	case YouTubeModerate:
		target = d.YouTube.Moderate
	case YouTubeStrict:
		target = d.YouTube.Strict
	default:
		return m
	}
	for _, n := range d.YouTube.Names {
		m[n] = target
	}
	return m
}

// Blocked lists the domains to block, each with everything below it; the slice
// is the caller's.
func Blocked(c Choice) []string {
	if !c.Search {
		return nil
	}
	return slices.Clone(parsed().Blocked)
}

// Redirected reports whether a name some Choice redirects, or the target of
// one, is domain or below it. domain is normalized.
func Redirected(domain string) bool { return parsed().above[domain] }

// Provider names whose safe-search name target is, "" for any other name.
func Provider(target string) string {
	d := parsed()
	for _, p := range d.Search {
		if p.Target == target {
			return p.Name
		}
	}
	if target != "" && (target == d.YouTube.Strict || target == d.YouTube.Moderate) {
		return youTubeName
	}
	return ""
}

// Entries is the whole catalogue; the slices are the caller's.
func Entries() Catalogue {
	d := parsed()
	enforced := make([]string, 0, len(d.Search))
	for _, p := range d.Search {
		enforced = append(enforced, p.Name)
	}
	return Catalogue{
		Enforced: enforced,
		YouTube:  slices.Clone(d.YouTube.Names),
		Blocked:  slices.Clone(d.Blocked),
	}
}

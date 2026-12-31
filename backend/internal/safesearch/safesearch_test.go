package safesearch

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const googleTarget = "forcesafesearch.google.com"

var hostname = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)

func TestRedirects_google(t *testing.T) {
	got := Redirects(Choice{Search: true})
	lines := 0
	for line := range strings.Lines(googleDomains) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		lines++
		if got["www"+line] != googleTarget {
			t.Errorf("www%s goes to %q", line, got["www"+line])
		}
	}
	if lines < 150 {
		t.Errorf("only %d Google domains", lines)
	}
	redirected := 0
	for _, target := range got {
		if target == googleTarget {
			redirected++
		}
	}
	if redirected != lines {
		t.Errorf("%d names go to Google, want one for each of the %d lines", redirected, lines)
	}
	for _, n := range []string{"www.google.com", "www.google.ch", "www.google.co.uk"} {
		if got[n] != googleTarget {
			t.Errorf("%s goes to %q", n, got[n])
		}
	}
}

func TestRedirects_otherProviders(t *testing.T) {
	got := Redirects(Choice{Search: true})
	maps.DeleteFunc(got, func(_, target string) bool { return target == googleTarget })
	want := map[string]string{
		"www.bing.com":     "strict.bing.com",
		"duckduckgo.com":   "safe.duckduckgo.com",
		"search.brave.com": "forcesafe.search.brave.com",
		"www.ecosia.org":   "strict-safe-search.ecosia.org",
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRedirects_youTubeIsIndependentOfSearch(t *testing.T) {
	names := []string{
		"www.youtube.com", "m.youtube.com", "youtubei.googleapis.com",
		"youtube.googleapis.com", "www.youtube-nocookie.com",
	}
	for level, target := range map[string]string{
		YouTubeOff:      "",
		YouTubeModerate: "restrictmoderate.youtube.com",
		YouTubeStrict:   "restrict.youtube.com",
		"unknown":       "",
	} {
		for _, search := range []bool{false, true} {
			want := Redirects(Choice{Search: search})
			if target != "" {
				for _, n := range names {
					want[n] = target
				}
			}
			if got := Redirects(Choice{Search: search, YouTube: level}); !maps.Equal(got, want) {
				t.Errorf("search %v, YouTube %q: got %v, want %v", search, level, got, want)
			}
		}
	}
	if got := Redirects(Choice{}); len(got) != 0 {
		t.Errorf("nothing chosen, still redirected: %v", got)
	}
}

func TestValidYouTube(t *testing.T) {
	for level, want := range map[string]bool{"": true, "moderate": true, "strict": true, "off": false, "Strict": false} {
		if got := ValidYouTube(level); got != want {
			t.Errorf("ValidYouTube(%q) = %v", level, got)
		}
	}
}

func TestBlocked_onlyWithSearch(t *testing.T) {
	if got := Blocked(Choice{YouTube: YouTubeStrict}); got != nil {
		t.Errorf("blocked without search: %v", got)
	}
	got := Blocked(Choice{Search: true})
	for _, d := range []string{
		"startpage.com", "search.yahoo.com", "yandex.kz", "yandex.by", "yandex.com.tr", "yandex.uz",
		// Hosts of a redirected engine that serve results past its safe-search name.
		"html.duckduckgo.com", "start.duckduckgo.com", "noai.duckduckgo.com", "cn.bing.com",
	} {
		if !slices.Contains(got, d) {
			t.Errorf("%s is not blocked", d)
		}
	}
}

func TestProvider(t *testing.T) {
	for target, want := range map[string]string{
		googleTarget:                    "Google",
		"strict.bing.com":               "Bing",
		"safe.duckduckgo.com":           "DuckDuckGo",
		"forcesafe.search.brave.com":    "Brave Search",
		"strict-safe-search.ecosia.org": "Ecosia",
		"restrict.youtube.com":          "YouTube",
		"restrictmoderate.youtube.com":  "YouTube",
		"www.google.com":                "",
		"":                              "",
	} {
		if got := Provider(target); got != want {
			t.Errorf("Provider(%q) = %q, want %q", target, got, want)
		}
	}
}

func TestRedirected(t *testing.T) {
	for domain, want := range map[string]bool{
		"www.google.com":               true,
		"google.com":                   true,
		"com":                          true,
		"google.co.uk":                 true,
		googleTarget:                   true,
		"www.bing.com":                 true,
		"bing.com":                     true,
		"youtube.com":                  true,
		"googleapis.com":               true,
		"restrictmoderate.youtube.com": true,
		"restrict.youtube.com":         true,
		"lite.duckduckgo.com":          false,
		"maps.google.com":              false,
		"x.www.google.com":             false,
		"oogle.com":                    false,
		"example.org":                  false,
		"":                             false,
	} {
		if got := Redirected(domain); got != want {
			t.Errorf("Redirected(%q) = %v", domain, got)
		}
	}
}

func TestEntries(t *testing.T) {
	e := Entries()
	if want := []string{"Google", "Bing", "DuckDuckGo", "Brave Search", "Ecosia"}; !slices.Equal(e.Enforced, want) {
		t.Errorf("enforced %v, want %v", e.Enforced, want)
	}
	if len(e.YouTube) != 5 {
		t.Errorf("YouTube names %v", e.YouTube)
	}
	if !slices.Equal(e.Blocked, Blocked(Choice{Search: true})) {
		t.Errorf("blocked %v", e.Blocked)
	}
}

func TestEntries_theCallerMayChangeTheResult(t *testing.T) {
	e := Entries()
	e.Enforced[0], e.YouTube[0], e.Blocked[0] = "changed", "changed", "changed"
	Blocked(Choice{Search: true})[0] = "changed"
	again := Entries()
	if again.Enforced[0] == "changed" || again.YouTube[0] == "changed" || again.Blocked[0] == "changed" {
		t.Error("a caller changed the catalogue")
	}
}

// A redirected name below a blocked domain would never be redirected, and a
// target that is itself redirected would never resolve.
func TestData_noConflicts(t *testing.T) {
	for _, level := range []string{YouTubeModerate, YouTubeStrict} {
		c := Choice{Search: true, YouTube: level}
		redirects := Redirects(c)
		for name, target := range redirects {
			if _, ok := redirects[target]; ok {
				t.Errorf("%s: its target %s is redirected too", name, target)
			}
			for _, d := range Blocked(c) {
				for _, n := range []string{name, target} {
					if n == d || strings.HasSuffix(n, "."+d) {
						t.Errorf("%s is redirected or a target, and blocked by %s", n, d)
					}
				}
			}
		}
	}
}

func TestData_wellFormed(t *testing.T) {
	d := parsed()
	names := slices.Concat(d.YouTube.Names, d.Blocked)
	targets := []string{d.YouTube.Strict, d.YouTube.Moderate}
	for _, p := range d.Search {
		if p.Name == "" || len(p.Names) == 0 {
			t.Errorf("provider %q has no name or redirects nothing", p.Name)
		}
		names = append(names, p.Names...)
		targets = append(targets, p.Target)
	}
	seen := map[string]bool{}
	for _, n := range slices.Concat(names, targets) {
		if !hostname.MatchString(n) {
			t.Errorf("%q is malformed", n)
		}
		if seen[n] {
			t.Errorf("%s is listed twice", n)
		}
		seen[n] = true
	}
}

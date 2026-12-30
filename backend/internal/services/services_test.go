package services

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/trick77/homeguard/internal/filter"
)

// shared are domains many sites use: only single names below them may be in the list.
var shared = []string{
	"akadns.net", "akamai.net", "akamaihd.net", "akamaized.net", "amazonaws.com", "azureedge.net", "b-cdn.net",
	"cloudflare.com", "cloudfront.net", "edgekey.net", "edgesuite.net", "fastly-edge.com", "fastly.net",
	"ggpht.com", "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "icloud.com", "llnwi.net",
	"microsoft.com", "office.net", "windows.net", "zendesk.com",
	// Of one company, but not of one service of it.
	"amazon.com", "amazon.de", "apple.com", "byteoversea.com", "disco-api.com", "fbcdn.net", "ibyteimg.com",
	"ibytedtos.com", "itunes.apple.com", "live-video.net", "media-amazon.com", "mycdn.me", "qq.com", "sinaimg.cn",
	"url.cn",
}

func TestList(t *testing.T) {
	stable := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	groups := []string{"social", "messenger", "dating", "streaming", "gaming", "shopping", "gambling", "ai", "other"}
	at := 0
	for i, e := range parsed().entries {
		if !stable.MatchString(e.ID) || strings.TrimSpace(e.Name) != e.Name {
			t.Errorf("id %q, name %q", e.ID, e.Name)
		}
		g := slices.Index(groups, e.Group)
		if g < at {
			t.Errorf("%s: group %q is unknown or not in one piece", e.ID, e.Group)
		}
		at = max(at, g)
		if i > 0 {
			if p := parsed().entries[i-1]; p.Group == e.Group && strings.ToLower(p.Name) > strings.ToLower(e.Name) {
				t.Errorf("%s comes after %s", p.Name, e.Name)
			}
		}
		for _, h := range e.Hosts {
			if slices.Contains(shared, h) {
				t.Errorf("%s: %s belongs to many sites", e.ID, h)
			}
			for _, other := range slices.Concat(e.Hosts, e.Exact) {
				if strings.HasSuffix(other, "."+h) {
					t.Errorf("%s: %s is below %s already", e.ID, other, h)
				}
			}
		}
		for _, n := range slices.Concat(e.Hosts, e.Exact) {
			if !filter.ValidName(n) || filter.Normalize(n) != n || !strings.Contains(n, ".") {
				t.Errorf("%s: %q is no normalized hostname", e.ID, n)
			}
			// A private one may be the service's own, for what its users publish there.
			if suffix, icann := publicsuffix.PublicSuffix(n); suffix == n && icann {
				t.Errorf("%s: %s is a public suffix", e.ID, n)
			}
		}
	}
}

func TestFind(t *testing.T) {
	names := NamesOf([]string{"tiktok", "prime-video", "youtube", "unknown"})
	for name, want := range map[string]string{
		"tiktok.com":                        "tiktok.com",
		"www.tiktok.com":                    "tiktok.com",
		"nottiktok.com":                     "",
		"p16-tiktokcdn-com.akamaized.net":   "p16-tiktokcdn-com.akamaized.net",
		"a.p16-tiktokcdn-com.akamaized.net": "",
		"akamaized.net":                     "",
		"atv-ps.amazon.com":                 "atv-ps.amazon.com",
		"www.amazon.com":                    "",
		"rr1---sn-4g5e6nsz.googlevideo.com": "googlevideo.com",
		"www.google.com":                    "",
		"twitch.tv":                         "", // not chosen
		"":                                  "",
		"com":                               "",
	} {
		if got := names.Find(name); got != want {
			t.Errorf("Find(%q) = %q, want %q", name, got, want)
		}
	}
	if got := (Names{}).Find("tiktok.com"); got != "" {
		t.Errorf("none chosen: %q", got)
	}
	// The shop takes neither the video service nor the cloud along.
	shop := NamesOf([]string{"amazon"})
	for name, want := range map[string]string{
		"amazon.com": "amazon.com", "www.amazon.com": "www.amazon.com", "atv-ps.amazon.com": "", "aws.amazon.com": "",
	} {
		if got := shop.Find(name); got != want {
			t.Errorf("Amazon alone, %s: %q, want %q", name, got, want)
		}
	}
	if s, ok := ByDomain("atv-ps.amazon.com"); !ok || s.ID != "prime-video" {
		t.Errorf("ByDomain = %+v, %v", s, ok)
	}
	if _, ok := ByDomain("www.tiktok.com"); ok {
		t.Error("ByDomain knows a name that is not in the list")
	}
	if len(All()) != len(parsed().entries) || !Known("tiktok") || Known("unknown") {
		t.Error("All or Known")
	}
}

func TestClock(t *testing.T) {
	for text, want := range map[string]Clock{"00:00": 0, "09:05": 545, "22:30": 1350, "24:00": 1440} {
		var c Clock
		if err := json.Unmarshal([]byte(`"`+text+`"`), &c); err != nil || c != want || c.String() != text {
			t.Errorf("%s = %d (%s), %v", text, c, c, err)
		}
	}
	for _, text := range []string{"", "9:05", "24:01", "25:00", "12:60", "12.30", "-1:00", "12:3a", "012:30", "+1:30"} {
		if err := new(Clock).UnmarshalText([]byte(text)); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    Schedule
		ok   bool
	}{
		{"none", nil, true},
		{"one", Schedule{{1, 1350, 1440}}, true},
		{"past midnight", Schedule{{1, 1350, 60}}, true},
		{"the whole day", Schedule{{1, 0, 1440}}, true},
		{"one after the other", Schedule{{1, 60, 120}, {1, 120, 180}, {2, 60, 120}}, true},
		{"up to the start of the next day", Schedule{{1, 1350, 60}, {2, 60, 120}}, true},
		{"no length", Schedule{{1, 60, 60}}, false},
		{"weekday 0", Schedule{{0, 60, 120}}, false},
		{"weekday 8", Schedule{{8, 60, 120}}, false},
		{"from 24:00", Schedule{{1, 1440, 60}}, false},
		{"after 24:00", Schedule{{1, 60, 1441}}, false},
		{"twice the same", Schedule{{1, 60, 120}, {1, 60, 120}}, false},
		{"overlap", Schedule{{1, 60, 120}, {1, 119, 180}}, false},
		{"overlap, the later one first", Schedule{{1, 119, 180}, {1, 60, 120}}, false},
		{"within", Schedule{{1, 60, 600}, {1, 120, 180}}, false},
		{"into the next day", Schedule{{1, 1350, 60}, {2, 30, 120}}, false},
		{"Sunday into Monday", Schedule{{1, 30, 120}, {7, 1350, 60}}, false},
		{"Sunday up to Monday", Schedule{{1, 60, 120}, {7, 1350, 60}}, true},
		{"too many", make(Schedule, maxFreeTimes+1), false},
	} {
		if err := tc.s.Check(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestUntil(t *testing.T) {
	zurich, err := time.LoadLocation("Europe/Zurich")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-03-02 is a Monday. The clocks go forward on Sunday, March 29 at 02:00, back on Sunday, October 25 at 03:00.
	at := func(s string) time.Time {
		t.Helper()
		v, err := time.ParseInLocation("2006-01-02 15:04", s, zurich)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	evening := Schedule{{1, 1350, 1440}}
	late := Schedule{{7, 1350, 60}}
	for _, tc := range []struct {
		name string
		s    Schedule
		now  string
		end  string // "" for not free
	}{
		{"none", nil, "2026-03-02 12:00", ""},
		{"before", evening, "2026-03-02 22:29", ""},
		{"first minute", evening, "2026-03-02 22:30", "2026-03-03 00:00"},
		{"last minute", evening, "2026-03-02 23:59", "2026-03-03 00:00"},
		{"at its end", evening, "2026-03-03 00:00", ""},
		{"another day", evening, "2026-03-03 23:00", ""},
		{"past midnight, before", late, "2026-03-08 23:00", "2026-03-09 01:00"},
		{"past midnight, after", late, "2026-03-09 00:59", "2026-03-09 01:00"},
		{"past midnight, over", late, "2026-03-09 01:00", ""},
		{"past midnight, the morning before", late, "2026-03-08 00:30", ""},
		{"one after the other", Schedule{{1, 1350, 1440}, {2, 0, 60}}, "2026-03-02 23:00", "2026-03-03 01:00"},
		{"the hour that is missing", Schedule{{7, 60, 240}}, "2026-03-29 03:30", "2026-03-29 04:00"},
		{"over at the clock's four", Schedule{{7, 60, 240}}, "2026-03-29 04:00", ""},
		{"the day of 25 hours", Schedule{{7, 0, 1440}}, "2026-10-25 23:30", "2026-10-26 00:00"},
	} {
		end, free := tc.s.Until(at(tc.now))
		if free != (tc.end != "") || free && !end.Equal(at(tc.end)) {
			t.Errorf("%s: %v, %v, want %q", tc.name, end, free, tc.end)
		}
	}
	always := Schedule{}
	for d := 1; d <= 7; d++ {
		always = append(always, FreeTime{d, 0, 1440})
	}
	if end, free := always.Until(at("2026-03-02 12:00")); !free || end.Before(at("2026-03-09 00:00")) {
		t.Errorf("always: %v, %v", end, free)
	}
}

func TestSorted(t *testing.T) {
	got := Schedule{{2, 60, 120}, {1, 1350, 60}, {1, 0, 60}}.Sorted()
	if want := (Schedule{{1, 0, 60}, {1, 1350, 60}, {2, 60, 120}}); !slices.Equal(got, want) {
		t.Errorf("Sorted = %v", got)
	}
	if Schedule(nil).Sorted() == nil {
		t.Error("nil for none")
	}
}

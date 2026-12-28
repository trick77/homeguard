package filter

import (
	"strings"
	"time"
)

// publishedKeys are what lists call the date of their version, in the comments at their top.
var publishedKeys = []string{"last modified", "last updated", "updated", "generated", "date"}

// publishedLayouts are the dates seen in the catalogue's lists. A zone's name counts only where its offset is known:
// time.Parse takes any other one for UTC.
var publishedLayouts = []struct {
	layout string
	loc    *time.Location
}{
	{time.RFC3339, time.UTC},
	{"2006-01-02T15:04:05Z0700", time.UTC},
	{"Mon, 2 Jan 2006 15:04:05 GMT", time.UTC},
	{"2 Jan 2006 15:04 UTC", time.UTC},
	{"2 January 2006 15:04:05 (UTC)", time.UTC},
	{"1/2/2006 15:04 (3:04 PM CST)", time.FixedZone("CST", -6*60*60)},
	{"1/2/2006 15:04 (3:04 PM CDT)", time.FixedZone("CDT", -5*60*60)},
}

// published reads the date out of a comment such as "# Last modified: 27 Dec 2026 23:05 UTC", the zero time for any
// other. A date it is not sure of is none.
func published(comment string) time.Time {
	key, value, ok := strings.Cut(strings.TrimLeft(comment, "#! \t"), ":")
	if !ok {
		return time.Time{}
	}
	key = strings.TrimSpace(key)
	for _, k := range publishedKeys {
		if !strings.EqualFold(key, k) {
			continue
		}
		value = strings.Join(strings.Fields(value), " ")
		for _, l := range publishedLayouts {
			t, err := time.ParseInLocation(l.layout, value, l.loc)
			// A year beyond four digits is no JSON: one list's text would take the whole answer down.
			if t = t.UTC(); err == nil && t.Year() >= 1990 && t.Year() < 2100 {
				return t
			}
		}
	}
	return time.Time{}
}

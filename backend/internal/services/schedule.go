package services

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	dayMinutes  = 24 * 60
	weekMinutes = 7 * dayMinutes

	// maxFreeTimes is far more than a week needs.
	maxFreeTimes = 50
)

// Clock is a time of day in minutes, 0 to 1440: the end of a day is 24:00. In JSON it is "22:30".
type Clock int

// String returns the time as 22:30.
func (c Clock) String() string { return fmt.Sprintf("%02d:%02d", int(c)/60, int(c)%60) }

// MarshalText implements encoding.TextMarshaler.
func (c Clock) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (c *Clock) UnmarshalText(b []byte) error {
	bad := errors.New("a time is written as 22:30, from 00:00 to 24:00")
	if len(b) != 5 || b[2] != ':' {
		return bad
	}
	var n [4]int
	for i, at := range []int{0, 1, 3, 4} {
		if b[at] < '0' || b[at] > '9' {
			return bad
		}
		n[i] = int(b[at] - '0')
	}
	h, m := n[0]*10+n[1], n[2]*10+n[3]
	if m > 59 || h*60+m > dayMinutes {
		return bad
	}
	*c = Clock(h*60 + m)
	return nil
}

// FreeTime is a time of the week. One whose To is before its From ends on the next day.
type FreeTime struct {
	Weekday int   `json:"weekday"` // when it starts: 1 is Monday, 7 Sunday
	From    Clock `json:"from"`
	To      Clock `json:"to"` // not part of it
}

func (f FreeTime) minutes() int {
	if f.To < f.From {
		return int(f.To-f.From) + dayMinutes
	}
	return int(f.To - f.From)
}

// Schedule is the free times of a policy.
type Schedule []FreeTime

// Check returns what is wrong with the schedule, nil for nothing.
func (s Schedule) Check() error {
	if len(s) > maxFreeTimes {
		return fmt.Errorf("there can be no more than %d free times", maxFreeTimes)
	}
	for i, f := range s {
		if f.Weekday < 1 || f.Weekday > 7 {
			return errors.New("a weekday is 1 for Monday to 7 for Sunday")
		}
		if f.From < 0 || f.From >= dayMinutes || f.To < 0 || f.To > dayMinutes || f.minutes() == 0 {
			return fmt.Errorf("a free time cannot last from %s to %s", f.From, f.To)
		}
		for _, o := range s[:i] {
			// How long after the start of one the other starts, around the end of the week.
			after := (f.start() - o.start() + weekMinutes) % weekMinutes
			if after < o.minutes() || weekMinutes-after < f.minutes() {
				return errors.New("two free times overlap")
			}
		}
	}
	return nil
}

func (f FreeTime) start() int { return (f.Weekday-1)*dayMinutes + int(f.From) }

// Sorted returns the schedule by start; the slice is the caller's and never nil.
func (s Schedule) Sorted() Schedule {
	out := append(Schedule{}, s...)
	slices.SortFunc(out, func(a, b FreeTime) int { return a.start() - b.start() })
	return out
}

// Until returns the end of the free time that is running at now, by the clock of now's location; false for none. Free
// times that follow each other without a gap count as one, up to a week.
func (s Schedule) Until(now time.Time) (time.Time, bool) {
	end, free := s.end(now)
	if !free {
		return time.Time{}, false
	}
	for range s {
		next, more := s.end(end)
		if !more {
			break
		}
		end = next
	}
	return end, true
}

// end is the end of the one free time that covers at.
func (s Schedule) end(at time.Time) (time.Time, bool) {
	y, m, d := at.Date()
	for _, f := range s {
		for _, day := range []int{d, d - 1} { // the one of yesterday may go past midnight
			// By the clock, not by adding hours: a day can have 23 or 25 of them.
			from := time.Date(y, m, day, 0, int(f.From), 0, 0, at.Location())
			if (int(time.Date(y, m, day, 12, 0, 0, 0, at.Location()).Weekday())+6)%7+1 != f.Weekday {
				continue
			}
			last := day
			if f.To < f.From {
				last++
			}
			to := time.Date(y, m, last, 0, int(f.To), 0, 0, at.Location())
			if !at.Before(from) && at.Before(to) {
				return to, true
			}
		}
	}
	return time.Time{}, false
}

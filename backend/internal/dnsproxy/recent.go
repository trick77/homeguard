package dnsproxy

import "time"

// recent counts what happened within a window of time, in slices of a 60th of it: the oldest slice goes as a whole, so
// the count never reaches back further than the window. Not safe for concurrent use.
type recent struct {
	start  time.Time // slices count from here: a time.Time's monotonic clock ignores a change of the wall clock
	slice  time.Duration
	counts [60]struct {
		at int64 // the slice counted, a place is used again a window later
		n  uint64
	}
}

func newRecent(window time.Duration, start time.Time) recent {
	return recent{start: start, slice: window / 60}
}

func (r *recent) at(now time.Time) int64 { return int64(max(now.Sub(r.start), 0) / r.slice) }

func (r *recent) add(now time.Time, n uint64) {
	at := r.at(now)
	c := &r.counts[at%int64(len(r.counts))]
	if c.at != at {
		c.at, c.n = at, 0
	}
	c.n += n
}

// full returns the counts of the last n slices that are over, oldest first and only those since start. n is below 60.
func (r *recent) full(now time.Time, n int) []uint64 {
	end := r.at(now)
	out := make([]uint64, 0, n)
	for at := max(end-int64(n), 0); at < end; at++ {
		c, sum := r.counts[at%int64(len(r.counts))], uint64(0)
		if c.at == at {
			sum = c.n
		}
		out = append(out, sum)
	}
	return out
}

func (r *recent) count(now time.Time) uint64 {
	oldest := r.at(now) - int64(len(r.counts)) + 1
	var sum uint64
	for _, c := range r.counts {
		if c.at >= oldest {
			sum += c.n
		}
	}
	return sum
}

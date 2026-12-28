package world

import (
	"cmp"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/behaviour"
)

// The mix of a device that is not quiet.
const (
	minViews, maxViews             = 1, 4 // page views of a session
	minSessionGap, maxSessionGap   = 5 * time.Minute, 30 * time.Minute
	minViewGap, maxViewGap         = 5 * time.Second, time.Minute
	minViewNames, maxViewNames     = 4, 15
	maxViewQuestions               = 45                     // under the burst the product's rate limit allows
	viewSpread                     = 900 * time.Millisecond // the names of a view; with a repeat it stays within 2 s
	nameSpread                     = 50 * time.Millisecond  // the questions for one name
	repeatShare                    = 0.01
	repeatAfter                    = time.Second
	adShare                        = 0.10                          // of a view's names, so about 8 % of the everyday questions
	maxAddedNames                  = 3                             // of a view, to the names of the one before it
	pushNames                      = 8                             // the background calls go to the few most frequent names
	minBackground, maxBackground   = time.Minute, 80 * time.Second // mean gap of a device, each spread as below
	minSpread, maxSpread           = 0.5, 1.5                      // wide enough never to be a beacon
	minOddGap, maxOddGap           = 2 * time.Minute, 10 * time.Minute
	reverseShare, localShare       = 0.40, 0.35                          // of the odd questions, the rest asks for rare types
	minMissingGap, maxMissingGap   = 150 * time.Second, 15 * time.Minute // at most 5 in any 10 min
	probeShare                     = 0.30                                // of the names that do not exist
	minProbeLength, maxProbeLength = 7, 14
)

// The mix of a quiet device.
const (
	checkInSpread = 0.02
	quietGap      = 5 * time.Minute // mean
)

// QuestionKind is what a question of the mix is about.
type QuestionKind int

// The kinds of questions.
const (
	Everyday QuestionKind = iota // under a domain of the device's Names
	Ad                           // one of World.AdNames
	NX                           // a name that does not exist
	Local                        // one of World.Local
	Reverse                      // the PTR name of a device's IPv4 address
	CheckIn                      // the device's CheckIn
)

// Question is one question of a step.
type Question struct {
	After time.Duration // since the start of its step
	Name  string        // normalized
	Qtype uint16
	Kind  QuestionKind
}

// Step is questions that belong together: a page view, a background call, a check-in.
type Step struct {
	Pause time.Duration // since the start of the previous step, of the mix for the first one
	// Background says that the device asks by itself, not for somebody who uses it.
	Background bool
	Questions  []Question // in the order of After, at least one
}

// Mix is the endless everyday traffic of one device, as it is while its owner is up. It knows no clock: a step comes
// with its pause, to be waited for or put on a time line. Not safe for concurrent use.
type Mix struct {
	w       *World
	d       *Device
	r       *rand.Rand
	now     time.Duration
	sources []*source
	taken   map[string]bool // the domains only the scenarios ask for in vain
}

// source is one of the independent causes of a device's traffic.
type source struct {
	at         time.Duration // of its next step
	background bool
	questions  func() []Question
	gap        func() time.Duration
}

// NewMix returns the mix of device d in world w. It reads only d's own fields: a copy with fewer Names, at least one
// besides CheckIn, gives a mix of those. The same state of rng always gives the same mix.
func (w *World) NewMix(d *Device, rng *rand.Rand) *Mix {
	m := &Mix{w: w, d: d, r: rng, taken: map[string]bool{}}
	if d.Quiet {
		m.quiet()
		return m
	}
	for _, name := range w.Scenarios.NXDomains {
		if domain, ok := behaviour.Registrable(name); ok {
			m.taken[domain] = true
		}
	}
	m.busy()
	return m
}

// Next returns the next step.
func (m *Mix) Next() Step {
	next := slices.MinFunc(m.sources, func(a, b *source) int { return cmp.Compare(a.at, b.at) })
	s := Step{Pause: next.at - m.now, Background: next.background, Questions: next.questions()}
	m.now = next.at
	next.at += next.gap()
	return s
}

func (m *Mix) add(first time.Duration, background bool, questions func() []Question, gap func() time.Duration) {
	m.sources = append(m.sources, &source{at: first, background: background, questions: questions, gap: gap})
}

func (m *Mix) quiet() {
	every := float64(m.d.CheckInEvery)
	m.add(m.between(0, m.d.CheckInEvery), true,
		func() []Question { return m.ask(0, m.d.CheckIn, CheckIn, dns.TypeA) },
		func() time.Duration { return time.Duration(every * m.spread(1-checkInSpread, 1+checkInSpread)) })

	names := slices.DeleteFunc(slices.Clone(m.d.Names), func(name string) bool { return name == m.d.CheckIn })
	irregular := func() time.Duration { return time.Duration(m.r.ExpFloat64() * float64(quietGap)) }
	m.add(irregular(), true,
		func() []Question { return m.ask(0, m.pick(names), Everyday, dns.TypeA) },
		irregular)
}

func (m *Mix) busy() {
	draw := m.weighted(m.d.Names)

	views := m.views()
	var session []visited
	m.add(m.between(0, minSessionGap), false,
		func() []Question {
			var questions []Question
			questions, session = m.view(draw, session, views == 1)
			return questions
		},
		func() time.Duration {
			if views--; views > 0 {
				return m.between(minViewGap, maxViewGap)
			}
			views, session = m.views(), nil
			return m.between(minSessionGap, maxSessionGap)
		})

	mean := float64(m.between(minBackground, maxBackground))
	background := func() time.Duration { return time.Duration(mean * m.spread(minSpread, maxSpread)) }
	push := m.weighted(m.d.Names[:min(pushNames, len(m.d.Names))])
	m.add(background(), true,
		func() []Question { return m.ask(0, push(), Everyday, m.addressTypes()...) },
		background)

	odd := func() time.Duration { return m.between(minOddGap, maxOddGap) }
	m.add(odd(), true, func() []Question { return m.odd(draw) }, odd)

	missing := func() time.Duration { return m.between(minMissingGap, maxMissingGap) }
	m.add(missing(), true, func() []Question { return m.ask(0, m.missing(), NX, dns.TypeA) }, missing)
}

func (m *Mix) views() int { return minViews + m.r.IntN(maxViews-minViews+1) }

// visited is a name a page asked for.
type visited struct {
	name string
	kind QuestionKind
}

// view returns the questions of a page view and the names it asked for. The names of the session's previous view come
// again, as on the pages of one site, and the last view adds none. So no name comes up once only in a session with
// several views: a rare one that did would now and then come at nearly equal intervals for hours, a beacon.
func (m *Mix) view(draw func() string, previous []visited, last bool) ([]Question, []visited) {
	page := slices.Clone(previous)
	want := len(page)
	switch {
	case want == 0:
		want = minViewNames + m.r.IntN(maxViewNames-minViewNames+1)
	case !last:
		want = min(want+m.r.IntN(maxAddedNames+1), maxViewNames)
	}
	want = min(want, len(m.d.Names))
	for len(page) < want {
		v := visited{draw(), Everyday}
		if m.r.Float64() < adShare {
			v = visited{m.pick(m.w.AdNames), Ad}
		}
		if !slices.Contains(page, v) {
			page = append(page, v)
		}
	}
	var questions []Question
	types := m.addressTypes()
	for i, v := range page {
		var after time.Duration
		if i > 0 {
			after = m.between(0, viewSpread)
		}
		questions = append(questions, m.ask(after, v.name, v.kind, types...)...)
	}
	for _, q := range questions {
		if len(questions) < maxViewQuestions && m.r.Float64() < repeatShare {
			q.After += repeatAfter
			questions = append(questions, q)
		}
	}
	slices.SortStableFunc(questions, func(a, b Question) int { return cmp.Compare(a.After, b.After) })
	return questions, page
}

// odd returns what is neither a page nor a push: a look around the home network or a rare type.
func (m *Mix) odd(draw func() string) []Question {
	switch x := m.r.Float64(); {
	case x < reverseShare:
		return m.ask(0, reverse(m.w.Devices[m.r.IntN(len(m.w.Devices))].V4), Reverse, dns.TypePTR)
	case x < reverseShare+localShare:
		switch name := m.pick(m.w.Local); name {
		case localServices:
			return m.ask(0, name, Local, dns.TypePTR)
		default:
			return m.ask(0, name, Local, dns.TypeA, dns.TypeAAAA)
		}
	}
	name := draw()
	switch qtype := []uint16{dns.TypeSRV, dns.TypeTXT, dns.TypeSVCB}[m.r.IntN(3)]; qtype {
	case dns.TypeSRV:
		domain, _ := behaviour.Registrable(name)
		return m.ask(0, "_https._tcp."+domain, Everyday, qtype)
	default:
		return m.ask(0, name, Everyday, qtype)
	}
}

// missing returns a name that does not exist: a single random label, as browsers use to find out whether a network
// answers everything, or one of the device's names mistyped.
func (m *Mix) missing() string {
	if m.r.Float64() < probeShare {
		b := make([]byte, minProbeLength+m.r.IntN(maxProbeLength-minProbeLength+1))
		for i := range b {
			b[i] = byte('a' + m.r.IntN(26)) //nolint:gosec // fits
		}
		return string(b)
	}
	for {
		name := m.pick(m.d.Names)
		domain, _ := behaviour.Registrable(name)
		host := strings.TrimSuffix(name, domain)
		word, rest, _ := strings.Cut(domain, "-")
		typo := []byte(word)
		i := m.r.IntN(len(typo) - 1)
		typo[i], typo[i+1] = typo[i+1], typo[i]
		domain = string(typo) + "-" + rest
		if !m.w.known[domain] && !m.taken[domain] {
			return host + domain
		}
	}
}

// ask returns one question for name per type, close together from after on.
func (m *Mix) ask(after time.Duration, name string, kind QuestionKind, types ...uint16) []Question {
	questions := make([]Question, len(types))
	for i, qtype := range types {
		questions[i] = Question{After: after, Name: name, Qtype: qtype, Kind: kind}
		after += m.between(0, nameSpread/time.Duration(len(types)))
	}
	return questions
}

// addressTypes are the types a dual-stack device asks for to open a connection.
func (m *Mix) addressTypes() []uint16 {
	if m.d.Apple {
		return []uint16{dns.TypeHTTPS, dns.TypeAAAA, dns.TypeA}
	}
	return []uint16{dns.TypeA, dns.TypeAAAA}
}

// weighted returns a function that draws from names, the n-th with the weight 1/n: a few come up very often.
func (m *Mix) weighted(names []string) func() string {
	upTo := make([]float64, len(names))
	var sum float64
	for i := range names {
		sum += 1 / float64(i+1)
		upTo[i] = sum
	}
	return func() string {
		i, _ := slices.BinarySearch(upTo, m.r.Float64()*sum)
		return names[i]
	}
}

func (m *Mix) pick(names []string) string { return names[m.r.IntN(len(names))] }

// between returns a duration from lo to hi, both included.
func (m *Mix) between(lo, hi time.Duration) time.Duration {
	return lo + time.Duration(m.r.Int64N(int64(hi-lo)+1))
}

// spread returns a factor from lo to hi.
func (m *Mix) spread(lo, hi float64) float64 { return lo + m.r.Float64()*(hi-lo) }

// reverse returns the normalized name a PTR question for addr has.
func reverse(addr netip.Addr) string {
	name, _ := dns.ReverseAddr(addr.String()) // fails for what is no address only
	return strings.TrimSuffix(name, ".")
}

// BackgroundOnly is the Activity up to which nobody uses the device: of its mix only the steps with Background are
// left, thinned to that share.
const BackgroundOnly = 0.1

// Activity is the share of its daytime traffic a device has at that local time, 0 to 1. It is for the seeded history
// only, live traffic is always by day. At 0 the device is out of the house.
func Activity(d *Device, at time.Time) float64 {
	hour := at.Hour()
	workday := at.Weekday() != time.Saturday && at.Weekday() != time.Sunday
	switch {
	case d.Quiet:
		return 1
	case workday && hour >= 8 && hour < 17 && (d.Kind == Phone || d.Name == workLaptop):
		return 0
	case hour < 6:
		return 0.05
	case d.Kind == TV && hour < 17:
		return BackgroundOnly
	case hour < 8 || hour == 23:
		return 0.5
	case hour < 17:
		return 0.4
	default:
		return 1
	}
}

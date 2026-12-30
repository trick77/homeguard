// Package redirect finds out whether the router sends DNS queries for a foreign resolver here. Only a device in the home
// can tell: what this host sends itself does not pass the router's rule for the home's network. So the owner runs a
// command there that asks foreign resolvers for names nobody else asks for, and then the device's usual resolver for one
// more: once that one is here, a name still missing is not on its way any more.
package redirect

import (
	"crypto/rand"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// zone holds the names of all checks. Not below .test or .invalid: resolvers answer those themselves, and one
	// between a device and this server would keep them.
	zone = "redirect-check.example"
	// keep is how long a check waits for its command.
	keep = 15 * time.Minute
	// maxChecks at once, the oldest one gives way.
	maxChecks = 16
	// repeatWithin is longer than the command's nslookup waits before it asks again. Some use the same few ids in every
	// run, so the same id later on is another run.
	repeatWithin = 10 * time.Second
)

// ErrNotFound is a check that is over or never was.
var ErrNotFound = errors.New("check not found")

// Arrival is what became of the query for a foreign resolver.
type Arrival string

const (
	// Missing did not arrive, or not yet while the check is not finished.
	Missing Arrival = "missing"
	// Redirected arrived.
	Redirected Arrival = "redirected"
	// Unanswered arrived and was repeated: the device asks again because no answer gets back to it.
	Unanswered Arrival = "unanswered"
	// Refused arrived from an address this server does not answer.
	Refused Arrival = "refused"
)

// Query is one that arrived here.
type Query struct {
	Name   string // normalized
	Qtype  uint16
	ID     uint16 // the message's
	Client netip.Addr
	Served bool // false: it is refused
}

// Names are what the command asks for: IPv4 and IPv6 a foreign resolver by such an address, Direct the usual one.
type Names struct {
	IPv4   string `json:"ipv4"`
	IPv6   string `json:"ipv6"`
	Direct string `json:"direct"`
}

// Check is one run of the command.
type Check struct {
	ID       string  `json:"id"`
	Names    Names   `json:"names"`
	IPv4     Arrival `json:"ipv4"`
	IPv6     Arrival `json:"ipv6"`
	Finished bool    `json:"finished"` // the last query is here: what is missing now stays missing
}

type question struct {
	name  string
	qtype uint16
}

// asked is the last arrival of a question.
type asked struct {
	Query
	at       time.Time
	repeated bool
}

type check struct {
	names   Names
	started time.Time
	asked   map[question]asked
}

// note keeps only the last arrival: the owner may run the command again, elsewhere or with a better rule. A repetition
// has the id of the query before it, another run has its own.
func (c *check) note(q Query, now time.Time) {
	k := question{q.Name, q.Qtype}
	last, known := c.asked[k]
	c.asked[k] = asked{q, now, known && last.Query == q && now.Sub(last.at) < repeatWithin}
}

func (c *check) arrival(name string) Arrival {
	a := Missing
	for q, last := range c.asked {
		switch {
		case q.name != name:
		case !last.Served:
			return Refused
		case last.repeated:
			a = Unanswered
		case a == Missing:
			a = Redirected
		}
	}
	return a
}

// Checker keeps the checks under way, in memory only.
type Checker struct {
	now func() time.Time

	mu     sync.Mutex
	checks map[string]*check
}

// New returns a Checker; now is nil for time.Now.
func New(now func() time.Time) *Checker {
	if now == nil {
		now = time.Now
	}
	return &Checker{now: now, checks: map[string]*check{}}
}

// Start begins a check.
func (c *Checker) Start() Check {
	id := strings.ToLower(rand.Text())
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drop()
	if len(c.checks) >= maxChecks {
		oldest := ""
		for id, ch := range c.checks {
			if oldest == "" || ch.started.Before(c.checks[oldest].started) {
				oldest = id
			}
		}
		delete(c.checks, oldest)
	}
	under := "." + id + "." + zone
	c.checks[id] = &check{
		names:   Names{IPv4: "ipv4" + under, IPv6: "ipv6" + under, Direct: "direct" + under},
		started: c.now(), asked: map[question]asked{},
	}
	return c.state(id)
}

// Get returns a check, or ErrNotFound.
func (c *Checker) Get(id string) (Check, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drop()
	if c.checks[id] == nil {
		return Check{}, ErrNotFound
	}
	return c.state(id), nil
}

// Asked notes a query and reports whether its name belongs to a check, also one that is over: such a name exists nowhere.
// Called on every query, so any other name costs no lock.
func (c *Checker) Asked(q Query) bool {
	rest, ok := strings.CutSuffix(q.Name, "."+zone)
	if !ok {
		return q.Name == zone
	}
	_, id, _ := strings.Cut(rest, ".")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drop()
	if ch := c.checks[id]; ch != nil {
		switch q.Name {
		case ch.names.IPv4, ch.names.IPv6, ch.names.Direct: // no other: anybody could fill the map
			ch.note(q, c.now())
		}
	}
	return true
}

// state is the check id, which exists. The caller holds mu.
func (c *Checker) state(id string) Check {
	ch := c.checks[id]
	return Check{
		ID: id, Names: ch.names, IPv4: ch.arrival(ch.names.IPv4), IPv6: ch.arrival(ch.names.IPv6),
		Finished: ch.arrival(ch.names.Direct) != Missing,
	}
}

// drop forgets the checks that are over. The caller holds mu.
func (c *Checker) drop() {
	for id, ch := range c.checks {
		if c.now().Sub(ch.started) >= keep {
			delete(c.checks, id)
		}
	}
}

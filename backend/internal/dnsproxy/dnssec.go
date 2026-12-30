package dnsproxy

import (
	"context"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DNSSEC says whether an upstream checks signatures.
type DNSSEC string

// What a probe can find.
const (
	DNSSECValidates DNSSEC = "validates"
	DNSSECDoesNot   DNSSEC = "does_not"
	DNSSECUnknown   DNSSEC = "unknown"
)

// brokenZone is signed wrongly on purpose, by the registry of .cz for tests like this one.
const brokenZone = "rhybar.cz."

// Validates asks u itself, past the filter and the cache, for two signs that it validates: the signed root zone comes
// back marked as authentic, or the broken zone is refused, but not when checking is disabled. One of them is enough. That
// it does not takes both: the broken zone may be repaired one day, and must not make an upstream look bad then.
// answered is false for a DNSSECUnknown that only says that u did not answer, or not even the root zone.
func Validates(ctx context.Context, u Upstream) (state DNSSEC, answered bool) {
	root, err := attempt(ctx, attemptTimeout, u, rootQuestion())
	rooted := err == nil && root.Rcode == dns.RcodeSuccess && len(root.Answer) > 0
	if rooted && root.AuthenticatedData {
		return DNSSECValidates, true
	}
	q := new(dns.Msg).SetQuestion(brokenZone, dns.TypeA)
	q.SetEdns0(ednsSize, false)
	checked, err := attempt(ctx, attemptTimeout, u, q)
	switch {
	case err != nil:
		return DNSSECUnknown, false
	case checked.Rcode == dns.RcodeSuccess && len(checked.Answer) > 0:
		if rooted {
			return DNSSECDoesNot, true
		}
	case checked.Rcode == dns.RcodeServerFailure:
		q = q.Copy()
		q.Id, q.CheckingDisabled = dns.Id(), true
		r, err := attempt(ctx, attemptTimeout, u, q)
		if err != nil {
			return DNSSECUnknown, false
		}
		if r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 {
			return DNSSECValidates, true
		}
	}
	return DNSSECUnknown, rooted
}

// rootQuestion is one every resolver can answer, with the signatures.
func rootQuestion() *dns.Msg {
	q := new(dns.Msg).SetQuestion(".", dns.TypeNS)
	q.SetEdns0(ednsSize, true)
	return q
}

const (
	// probeEvery is how often an upstream is probed again: its operator may switch validation on or off.
	probeEvery = 6 * time.Hour
	// retryFirst is the wait before those still unknown are probed again. It doubles up to retryMax.
	retryFirst = time.Minute
	retryMax   = 30 * time.Minute
)

// Prober keeps in memory which upstreams validate.
type Prober struct {
	now  func() time.Time
	wake chan struct{} // holds one: a change during a round starts another

	mu     sync.Mutex
	ups    []Upstream
	states map[string]probed // by Address, only those of ups
}

type probed struct {
	state DNSSEC
	at    time.Time
}

// NewProber returns a Prober that knows no upstream yet. now is the time a result carries, nil for time.Now.
func NewProber(now func() time.Time) *Prober {
	if now == nil {
		now = time.Now
	}
	return &Prober{now: now, wake: make(chan struct{}, 1), states: map[string]probed{}}
}

// SetUpstreams replaces the upstreams and has Run probe them. What is known about one that stays counts until then.
func (p *Prober) SetUpstreams(ups []Upstream) {
	p.mu.Lock()
	states := make(map[string]probed, len(ups))
	for _, u := range ups {
		if s, ok := p.states[u.Address()]; ok {
			states[u.Address()] = s
		}
	}
	p.ups, p.states = ups, states
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// State returns what the last probe the upstream with this address answered found and when. Without an answer so far it
// is DNSSECUnknown at the last probe, and at the zero time before the first one.
func (p *Prober) State(address string) (DNSSEC, time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.states[address]
	if !ok {
		return DNSSECUnknown, time.Time{}
	}
	return s.state, s.at
}

// Run probes after every SetUpstreams, also one before Run, and every probeEvery until ctx ends; those still unknown
// sooner.
func (p *Prober) Run(ctx context.Context) {
	t := time.NewTicker(probeEvery)
	defer t.Stop()
	wait := retryFirst
	retry := time.NewTimer(wait)
	defer retry.Stop()
	for {
		ups := p.upstreams
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
			wait = retryFirst
		case <-t.C:
		case <-retry.C:
			ups = p.unknown
			wait = min(2*wait, retryMax)
		}
		p.probe(ctx, ups())
		if len(p.unknown()) > 0 {
			retry.Reset(wait)
		} else {
			retry.Stop()
			wait = retryFirst
		}
	}
}

func (p *Prober) upstreams() []Upstream {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ups
}

// unknown are the upstreams nothing is known about.
func (p *Prober) unknown() []Upstream {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []Upstream
	for _, u := range p.ups {
		if !p.states[u.Address()].known() {
			out = append(out, u)
		}
	}
	return out
}

func (s probed) known() bool { return s.state == DNSSECValidates || s.state == DNSSECDoesNot }

// probe asks all of ups at once: a dead one takes seconds.
func (p *Prober) probe(ctx context.Context, ups []Upstream) {
	var wg sync.WaitGroup
	for _, u := range ups {
		wg.Go(func() {
			state, answered := Validates(ctx, u)
			if ctx.Err() != nil {
				return // cut off by the shutdown
			}
			p.store(u.Address(), probed{state, p.now()}, answered)
		})
	}
	wg.Wait()
}

// store keeps s, unless the upstream was removed meanwhile, or did not answer and is known.
func (p *Prober) store(address string, s probed, answered bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !answered && p.states[address].known() {
		return
	}
	for _, u := range p.ups {
		if u.Address() == address {
			p.states[address] = s
			return
		}
	}
}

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
func Validates(ctx context.Context, u Upstream) DNSSEC {
	root, err := attempt(ctx, u, rootQuestion())
	rooted := err == nil && root.Rcode == dns.RcodeSuccess && len(root.Answer) > 0
	if rooted && root.AuthenticatedData {
		return DNSSECValidates
	}
	q := new(dns.Msg).SetQuestion(brokenZone, dns.TypeA)
	q.SetEdns0(ednsSize, false)
	checked, err := attempt(ctx, u, q)
	switch {
	case err != nil:
		return DNSSECUnknown
	case checked.Rcode == dns.RcodeSuccess && len(checked.Answer) > 0:
		if rooted {
			return DNSSECDoesNot
		}
	case checked.Rcode == dns.RcodeServerFailure:
		q = q.Copy()
		q.Id, q.CheckingDisabled = dns.Id(), true
		if r, err := attempt(ctx, u, q); err == nil && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 {
			return DNSSECValidates
		}
	}
	return DNSSECUnknown
}

// rootQuestion is one every resolver can answer, with the signatures.
func rootQuestion() *dns.Msg {
	q := new(dns.Msg).SetQuestion(".", dns.TypeNS)
	q.SetEdns0(ednsSize, true)
	return q
}

// probeEvery is how often an upstream is probed again: its operator may switch validation on or off.
const probeEvery = 6 * time.Hour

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

// State returns what the last probe of the upstream with this address found and when, DNSSECUnknown and the zero time
// before the first one.
func (p *Prober) State(address string) (DNSSEC, time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.states[address]
	if !ok {
		return DNSSECUnknown, time.Time{}
	}
	return s.state, s.at
}

// Run probes after every SetUpstreams, also one before Run, and every probeEvery until ctx ends.
func (p *Prober) Run(ctx context.Context) {
	t := time.NewTicker(probeEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		case <-t.C:
		}
		p.probe(ctx)
	}
}

// probe asks all of them at once: a dead one takes seconds.
func (p *Prober) probe(ctx context.Context) {
	p.mu.Lock()
	ups := p.ups
	p.mu.Unlock()
	var wg sync.WaitGroup
	for _, u := range ups {
		wg.Go(func() {
			state := Validates(ctx, u)
			if ctx.Err() != nil {
				return // cut off by the shutdown
			}
			p.store(u.Address(), probed{state, p.now()})
		})
	}
	wg.Wait()
}

// store keeps s, unless the upstream was removed meanwhile.
func (p *Prober) store(address string, s probed) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, u := range p.ups {
		if u.Address() == address {
			p.states[address] = s
			return
		}
	}
}

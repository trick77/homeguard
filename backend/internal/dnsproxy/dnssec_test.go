package dnsproxy

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

// signs is a resolver as the probe sees it.
type signs struct {
	silent  bool
	ad      bool // marks the signed root as authentic
	root    int  // rcode of the root zone
	checked int  // rcode of the broken zone
	cd      int  // the same with checking disabled
}

func (s signs) answer(q *dns.Msg) (*dns.Msg, error) {
	if s.silent {
		return broken(q)
	}
	m, rcode := new(dns.Msg), s.checked
	switch name := q.Question[0].Name; {
	case name == ".":
		if opt := q.IsEdns0(); opt == nil || !opt.Do() || q.Question[0].Qtype != dns.TypeNS {
			return broken(q)
		}
		rcode = s.root
		m.Answer = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "a.example."}}
	case name == brokenZone && q.Question[0].Qtype == dns.TypeA:
		if q.CheckingDisabled {
			rcode = s.cd
		}
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: loopback}}
	default:
		return broken(q)
	}
	answer := m.Answer
	m.SetRcode(q, rcode)
	if rcode == dns.RcodeSuccess {
		m.Answer = answer
	}
	m.AuthenticatedData = s.ad && q.Question[0].Name == "."
	return m, nil
}

func TestValidates(t *testing.T) {
	const good, fail = dns.RcodeSuccess, dns.RcodeServerFailure
	for name, c := range map[string]struct {
		signs
		want DNSSEC
	}{
		"validates":                        {signs{ad: true, checked: fail}, DNSSECValidates},
		"validates, but hides the mark":    {signs{checked: fail}, DNSSECValidates},
		"validates, the root is refused":   {signs{root: fail, checked: fail}, DNSSECValidates},
		"does not":                         {signs{}, DNSSECDoesNot},
		"validates, test zone repaired":    {signs{ad: true}, DNSSECValidates},
		"validates, test zone gone":        {signs{ad: true, checked: fail, cd: fail}, DNSSECValidates},
		"silent":                           {signs{silent: true}, DNSSECUnknown},
		"no mark, test zone gone":          {signs{checked: fail, cd: fail}, DNSSECUnknown},
		"no mark, test zone not found":     {signs{checked: dns.RcodeNameError}, DNSSECUnknown},
		"root refused, test zone resolves": {signs{root: fail, checked: good}, DNSSECUnknown},
	} {
		if got := Validates(t.Context(), &fake{fn: c.answer}); got != c.want {
			t.Errorf("%s = %s, want %s", name, got, c.want)
		}
	}
}

// named is a resolver at an address whose signs change.
type named struct {
	address string
	rounds  atomic.Int32
	signs   atomic.Pointer[signs]
}

func newNamed(address string, s signs) *named {
	n := &named{address: address}
	n.signs.Store(&s)
	return n
}

func (n *named) String() string  { return "named" }
func (n *named) Address() string { return n.address }
func (n *named) Encrypted() bool { return false }

func (n *named) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	if q.Question[0].Name == "." {
		n.rounds.Add(1)
	}
	return n.signs.Load().answer(q)
}

func TestProber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p := NewProber(nil)
		want := func(address string, state DNSSEC, at time.Time) {
			t.Helper()
			synctest.Wait()
			if s, got := p.State(address); s != state || !got.Equal(at) {
				t.Errorf("%s = %s at %v, want %s at %v", address, s, got, state, at)
			}
		}
		start := time.Now()
		a, b := newNamed("a", signs{ad: true}), newNamed("b", signs{})
		p.SetUpstreams([]Upstream{a, b})
		want("a", DNSSECUnknown, time.Time{})
		go p.Run(ctx)
		want("a", DNSSECValidates, start)
		want("b", DNSSECDoesNot, start)

		// What changes at the resolver shows in the next round.
		b.signs.Store(&signs{ad: true})
		time.Sleep(probeEvery - time.Second)
		want("b", DNSSECDoesNot, start)
		time.Sleep(time.Second)
		want("b", DNSSECValidates, start.Add(probeEvery))

		time.Sleep(time.Hour)
		p.SetUpstreams([]Upstream{newNamed("c", signs{}), a})
		want("c", DNSSECDoesNot, start.Add(probeEvery+time.Hour))
		want("a", DNSSECValidates, start.Add(probeEvery+time.Hour))
		want("b", DNSSECUnknown, time.Time{})
		if a.rounds.Load() != 3 || b.rounds.Load() != 2 {
			t.Errorf("rounds = %d, %d, want 3, 2", a.rounds.Load(), b.rounds.Load())
		}
	})
}

// A round under way neither blocks a reader nor brings a removed upstream back, and the change gets its own round.
func TestProber_changeDuringARound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p := NewProber(nil)
		a := newNamed("a", signs{ad: true})
		p.SetUpstreams([]Upstream{slowUpstream{}, a})
		go p.Run(ctx)
		synctest.Wait()
		if s, at := p.State("slow"); s != DNSSECUnknown || !at.IsZero() {
			t.Errorf("slow = %s at %v before its answer", s, at)
		}
		p.SetUpstreams([]Upstream{a})
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, at := p.State("slow"); !at.IsZero() {
			t.Error("a removed upstream came back")
		}
		if n := a.rounds.Load(); n != 2 {
			t.Errorf("%d rounds, want 2", n)
		}
	})
}

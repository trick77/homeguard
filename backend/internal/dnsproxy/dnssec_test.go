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
		want     DNSSEC
		answered bool
	}{
		"validates":                        {signs{ad: true, checked: fail}, DNSSECValidates, true},
		"validates, but hides the mark":    {signs{checked: fail}, DNSSECValidates, true},
		"validates, the root is refused":   {signs{root: fail, checked: fail}, DNSSECValidates, true},
		"does not":                         {signs{}, DNSSECDoesNot, true},
		"validates, test zone repaired":    {signs{ad: true}, DNSSECValidates, true},
		"validates, test zone gone":        {signs{ad: true, checked: fail, cd: fail}, DNSSECValidates, true},
		"silent":                           {signs{silent: true}, DNSSECUnknown, false},
		"no mark, test zone gone":          {signs{checked: fail, cd: fail}, DNSSECUnknown, true},
		"no mark, test zone not found":     {signs{checked: dns.RcodeNameError}, DNSSECUnknown, true},
		"root refused, test zone resolves": {signs{root: fail, checked: good}, DNSSECUnknown, false},
		"cannot resolve anything":          {signs{root: fail, checked: fail, cd: fail}, DNSSECUnknown, false},
	} {
		if got, answered := Validates(t.Context(), &fake{fn: c.answer}); got != c.want || answered != c.answered {
			t.Errorf("%s = %s, %v, want %s, %v", name, got, answered, c.want, c.answered)
		}
	}
	for failing := 2; failing <= 3; failing++ {
		n := 0
		_, answered := Validates(t.Context(), &fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
			if n++; n == failing {
				return broken(q)
			}
			return signs{checked: fail}.answer(q)
		}})
		if answered {
			t.Errorf("question %d got no answer, and that counts as one", failing)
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

// wants returns a check of what p knows once its round is over.
func wants(t *testing.T, p *Prober) func(address string, state DNSSEC, at time.Time) {
	t.Helper()
	return func(address string, state DNSSEC, at time.Time) {
		t.Helper()
		synctest.Wait()
		if s, got := p.State(address); s != state || !got.Equal(at) {
			t.Errorf("%s = %s at %v, want %s at %v", address, s, got, state, at)
		}
	}
}

func TestProber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p := NewProber(nil)
		want := wants(t, p)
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

func TestProber_retriesTheUnknown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p := NewProber(nil)
		want := wants(t, p)
		start := time.Now()
		a, b := newNamed("a", signs{ad: true}), newNamed("b", signs{silent: true})
		p.SetUpstreams([]Upstream{a, b})
		go p.Run(ctx)
		want("a", DNSSECValidates, start)
		want("b", DNSSECUnknown, start)

		b.signs.Store(&signs{ad: true})
		time.Sleep(retryFirst - time.Second)
		want("b", DNSSECUnknown, start)
		time.Sleep(time.Second)
		want("b", DNSSECValidates, start.Add(retryFirst))
		time.Sleep(time.Hour)
		synctest.Wait()
		if a.rounds.Load() != 1 || b.rounds.Load() != 2 {
			t.Errorf("rounds = %d, %d, want 1, 2", a.rounds.Load(), b.rounds.Load())
		}

		// One that stays silent is asked after 1, 3, 7, 15 and 31 minutes, then every 30.
		c := newNamed("c", signs{silent: true})
		p.SetUpstreams([]Upstream{c})
		for minutes, rounds := range []int32{0: 1, 1: 2, 3: 3, 7: 4, 15: 5, 31: 6, 61: 7, 91: 8} {
			synctest.Wait()
			if n := c.rounds.Load(); rounds != 0 && n != rounds {
				t.Errorf("%d rounds after %d minutes, want %d", n, minutes, rounds)
			}
			time.Sleep(time.Minute)
		}
	})
}

func TestProber_noAnswerLeavesWhatIsKnown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p := NewProber(nil)
		want := wants(t, p)
		start := time.Now()
		a, b := newNamed("a", signs{ad: true}), newNamed("b", signs{})
		p.SetUpstreams([]Upstream{a, b})
		go p.Run(ctx)
		want("a", DNSSECValidates, start)

		a.signs.Store(&signs{silent: true})
		b.signs.Store(&signs{silent: true})
		time.Sleep(probeEvery)
		want("a", DNSSECValidates, start)
		want("b", DNSSECDoesNot, start)
		if n := a.rounds.Load(); n != 2 {
			t.Errorf("%d rounds, want 2", n)
		}

		// Signs that contradict each other are an answer.
		a.signs.Store(&signs{checked: dns.RcodeNameError})
		time.Sleep(probeEvery)
		want("a", DNSSECUnknown, start.Add(2*probeEvery))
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

package dnsproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func TestParseUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1": "192.0.2.1:53", "192.0.2.1:5353": "192.0.2.1:5353",
		"2001:db8::1": "[2001:db8::1]:53", "[2001:db8::1]": "[2001:db8::1]:53", "[2001:db8::1]:54": "[2001:db8::1]:54",
		"https://192.0.2.1/KEY/dns-query?key=KEY": "https://192.0.2.1",
		"tls://192.0.2.1":                         "tls://192.0.2.1:853", "tls://192.0.2.1:8853": "tls://192.0.2.1:8853",
		"tls://2001:db8::1": "tls://[2001:db8::1]:853", "tls://[2001:db8::1]:54": "tls://[2001:db8::1]:54",
		"dns.example": "", "https://dns.example/dns-query": "", "https://%zz": "",
		"tls://dns.example": "", "tls://192.0.2.1/x": "", "tls://": "", "quic://192.0.2.1": "",
	} {
		u, err := ParseUpstream(in)
		switch {
		case want == "" && err == nil:
			t.Errorf("%s passed as %s", in, u)
		case want == "" && in != "tls://" && strings.Contains(err.Error(), in):
			t.Errorf("the error quotes the value: %v", err)
		case want != "" && (err != nil || u.String() != want):
			t.Errorf("%s = %v, %v, want %s", in, u, err, want)
		case want != "":
			if u.Encrypted() != strings.Contains(in, "://") {
				t.Errorf("%s: encrypted = %v", in, u.Encrypted())
			}
			// What the database keeps reads back as the same one.
			if again, err := ParseUpstream(u.Address()); err != nil || again.Address() != u.Address() {
				t.Errorf("%s is stored as %s, which reads as %v, %v", in, u.Address(), again, err)
			}
			if strings.Contains(in, "KEY") && u.Address() != in {
				t.Errorf("%s lost something: %s", in, u.Address())
			}
		}
	}
}

// listen serves h on one free port, UDP and TCP, and returns its address.
func listen(t *testing.T, h dns.Handler) string {
	t.Helper()
	var (
		pc net.PacketConn
		l  net.Listener
	)
	// The UDP port the kernel picks may be taken on TCP: another try gets another one.
	for try := 0; ; try++ {
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		_ = pc.Close()
		if try == 20 {
			t.Fatal(err)
		}
	}
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: l, Handler: h}} {
		go func() { _ = s.ActivateAndServe() }()
	}
	t.Cleanup(func() { _ = pc.Close(); _ = l.Close() })
	return pc.LocalAddr().String()
}

func query(name string) *dns.Msg { return new(dns.Msg).SetQuestion(name, dns.TypeA) }

func TestPlain_retriesATruncatedAnswerOverTCP(t *testing.T) {
	addr := listen(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg).SetReply(r)
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
			m.Truncated = true
		} else {
			m.Answer = append(m.Answer, rr(t, "a.example. 60 IN A 192.0.2.1"))
		}
		_ = w.WriteMsg(m)
	}))
	u, err := ParseUpstream(addr)
	if err != nil {
		t.Fatal(err)
	}
	m, err := u.Exchange(t.Context(), query("a.example."))
	if err != nil || m.Truncated || len(m.Answer) != 1 {
		t.Fatalf("answer = %v, %v", m, err)
	}
}

// A client of its own that gives up earlier would take the sole upstream's longer time away again.
func TestPlain_waitsAsLongAsItsContext(t *testing.T) {
	t.Parallel()
	u, err := ParseUpstream(listen(t, dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) {})))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), attemptTimeout+200*time.Millisecond)
	defer cancel()
	m, err := u.Exchange(ctx, query("a.example."))
	if err == nil || ended(ctx) == nil {
		t.Errorf("gave up before its context: %v, %v", m, err)
	}
}

func TestPool_soleUpstreamGetsLonger(t *testing.T) {
	const slow = attemptTimeout + time.Second
	for _, tc := range []struct {
		what   string
		ups    []Upstream
		answer bool
		took   time.Duration
		want   []UpstreamCounters
	}{
		{
			"one, slow", []Upstream{&timed{"one", slow, reply(dns.RcodeSuccess)}}, true, slow,
			[]UpstreamCounters{{"one", 1, 0, map[int]uint64{int(slow.Milliseconds()): 1}, 0}},
		},
		{
			"one, dead", []Upstream{slowUpstream{}}, false, soleTimeout,
			[]UpstreamCounters{{"slow", 1, 1, map[int]uint64{}, 0}},
		},
		{
			"two, the first dead", []Upstream{slowUpstream{}, &timed{"two", 0, reply(dns.RcodeSuccess)}}, true, attemptTimeout,
			[]UpstreamCounters{{"slow", 1, 1, map[int]uint64{}, 0}, {"two", 1, 0, map[int]uint64{0: 1}, 0}},
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), queryTimeout)
			defer cancel()
			p := newPool(tc.ups...)
			p.count = &attempts{}
			start := time.Now()
			m, err := p.Exchange(ctx, query("a.example."))
			if (err == nil) != tc.answer {
				t.Errorf("%s: answer = %v, %v", tc.what, m, err)
			}
			if took := time.Since(start); took != tc.took {
				t.Errorf("%s: took %v, want %v", tc.what, took, tc.took)
			}
			if got := p.count.take(); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s: counted %+v, want %+v", tc.what, got, tc.want)
			}
		})
	}
}

func TestHTTPS(t *testing.T) {
	status, garbage := http.StatusOK, false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m := new(dns.Msg).SetReply(q)
		m.Answer = append(m.Answer, rr(t, "a.example. 60 IN A 192.0.2.1"))
		wire, _ := m.Pack()
		if garbage {
			wire = []byte("nope")
		}
		w.WriteHeader(status)
		_, _ = w.Write(wire)
	}))
	defer srv.Close()
	u := newHTTPS(srv.URL, srv.Client().Transport)
	if m, err := u.Exchange(t.Context(), query("a.example.")); err != nil || len(m.Answer) != 1 {
		t.Fatalf("answer = %v, %v", m, err)
	}
	garbage = true
	if _, err := u.Exchange(t.Context(), query("a.example.")); err == nil {
		t.Error("garbage passed")
	}
	status = http.StatusBadGateway
	if _, err := u.Exchange(t.Context(), query("a.example.")); err == nil || !strings.Contains(err.Error(), "502") {
		t.Errorf("err = %v, want the status", err)
	}
}

// fake is an upstream answering through fn.
type fake struct {
	calls int
	fn    func(q *dns.Msg) (*dns.Msg, error)
}

func (*fake) String() string  { return "fake" }
func (*fake) Address() string { return "fake" }
func (*fake) Encrypted() bool { return false }

func (f *fake) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	f.calls++
	return f.fn(q)
}

func reply(rcode int) func(*dns.Msg) (*dns.Msg, error) {
	return func(q *dns.Msg) (*dns.Msg, error) { return new(dns.Msg).SetRcode(q, rcode), nil }
}

func broken(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("down") }

func newPool(ups ...Upstream) *pool { return &pool{ups: ups, log: slog.New(slog.DiscardHandler)} }

func TestPool_standInUntilThePreferredOneIsDueAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		preferred, second := &fake{fn: broken}, &fake{fn: reply(dns.RcodeSuccess)}
		p := newPool(preferred, second)
		var logged bytes.Buffer
		p.log = slog.New(slog.NewTextHandler(&logged, nil))
		ask := func(wantPreferred, wantSecond int) {
			t.Helper()
			time.Sleep(time.Millisecond) // one after the other, not at once
			if _, err := p.Exchange(t.Context(), query("a.example.")); err != nil {
				t.Fatal(err)
			}
			if preferred.calls != wantPreferred || second.calls != wantSecond {
				t.Fatalf("calls = %d, %d, want %d, %d", preferred.calls, second.calls, wantPreferred, wantSecond)
			}
		}
		// Two failures and a success start the count over.
		ask(1, 1)
		ask(2, 2)
		preferred.fn = reply(dns.RcodeSuccess)
		ask(3, 2)
		preferred.fn = broken
		ask(4, 3)
		ask(5, 4)
		if logged.Len() != 0 {
			t.Errorf("logged too early: %s", &logged)
		}
		ask(6, 5)
		ask(6, 6)
		if n := strings.Count(logged.String(), "stands in"); n != 1 {
			t.Errorf("%d log lines, want 1: %s", n, &logged)
		}
		time.Sleep(preferAgain)
		ask(7, 7) // still down
		ask(7, 8)
		preferred.fn = reply(dns.RcodeSuccess)
		time.Sleep(preferAgain)
		ask(8, 8)
		ask(9, 8)
	})
}

func TestPool_parallelFailuresCountOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPool(slowUpstream{}, serial(&fake{fn: reply(dns.RcodeSuccess)}))
		var wg sync.WaitGroup
		for range 2 * maxFailures {
			wg.Go(func() { _, _ = p.Exchange(t.Context(), query("a.example.")) })
		}
		wg.Wait()
		if p.failures != 1 || p.first != 0 {
			t.Errorf("failures, first = %d, %d, want 1, 0", p.failures, p.first)
		}
	})
}

// slowUpstream never answers in time.
type slowUpstream struct{}

func (slowUpstream) String() string  { return "slow" }
func (slowUpstream) Address() string { return "slow" }
func (slowUpstream) Encrypted() bool { return false }

func (slowUpstream) Exchange(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestHTTPS_errorsHideTheKey(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	u := newHTTPS(srv.URL+"/dns-query?key=SECRET", srv.Client().Transport)
	srv.Close()
	if _, err := u.Exchange(t.Context(), query("a.example.")); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("err = %v", err)
	}
}

func TestPool_anUnhelpfulAnswerAsksTheNextAndKeepsTheOrder(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented, dns.RcodeFormatError} {
		first, dead, last := &fake{fn: reply(rcode)}, &fake{fn: broken}, &fake{fn: reply(dns.RcodeSuccess)}
		p := newPool(first, dead, last)
		for range maxFailures + 1 {
			if m, err := p.Exchange(t.Context(), query("a.example.")); err != nil || m.Rcode != dns.RcodeSuccess {
				t.Fatalf("%s: answer = %v, %v", dns.RcodeToString[rcode], m, err)
			}
		}
		if first.calls != maxFailures+1 {
			t.Errorf("%s: calls = %d, want %d", dns.RcodeToString[rcode], first.calls, maxFailures+1)
		}
	}
}

func TestPool_failures(t *testing.T) {
	if m, err := newPool().Exchange(t.Context(), query("a.example.")); err == nil {
		t.Errorf("no upstream at all = %v, want an error", m)
	}
	servfail := &fake{fn: reply(dns.RcodeServerFailure)}
	p := newPool(servfail, &fake{fn: broken})
	if m, err := p.Exchange(t.Context(), query("a.example.")); err != nil || m.Rcode != dns.RcodeServerFailure {
		t.Errorf("servfail + dead = %v, %v", m, err)
	}
	other := &fake{fn: func(q *dns.Msg) (*dns.Msg, error) {
		m := new(dns.Msg).SetReply(q)
		m.Question = []dns.Question{{Name: "evil.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
		return m, nil
	}}
	p = newPool(other, &fake{fn: broken})
	if _, err := p.Exchange(t.Context(), query("a.example.")); err == nil || !strings.Contains(err.Error(), "another question") {
		t.Errorf("err = %v", err)
	}
}

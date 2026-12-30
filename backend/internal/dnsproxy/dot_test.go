package dnsproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"
)

// selfSigned returns a certificate for ips and the pool that trusts it.
func selfSigned(t *testing.T, ips ...net.IP) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"dns.example"}, IPAddresses: ips, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if c, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// dotServer is a DNS over TLS server; answers is how many queries the nth connection (from 1) answers before it hangs up.
type dotServer struct {
	handshakes atomic.Int32
	hungUp     chan struct{} // gets one for every connection that ended
}

// serveDoT starts one whose certificate names ips and returns an upstream that trusts it.
func serveDoT(t *testing.T, answers func(conn int32) int, ips ...net.IP) (*dotServer, *dot) {
	t.Helper()
	cert, roots := selfSigned(t, ips...)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &dotServer{hungUp: make(chan struct{}, 100)}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c.(*tls.Conn), answers)
		}
	}()
	u, err := ParseUpstream("tls://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	d := u.(*dot)
	d.client.TLSConfig.RootCAs = roots
	d.client.Timeout = 2 * waittest.HangGuard // a stall of the machine must not look like a dead connection
	t.Cleanup(func() { _ = d.Close() })
	return s, d
}

func (s *dotServer) serve(tc *tls.Conn, answers func(int32) int) {
	defer func() { _ = tc.Close(); s.hungUp <- struct{}{} }()
	if tc.Handshake() != nil {
		return
	}
	c := &dns.Conn{Conn: tc}
	for range answers(s.handshakes.Add(1)) {
		q, err := c.ReadMsg()
		if err != nil {
			return
		}
		if c.WriteMsg(new(dns.Msg).SetReply(q)) != nil {
			return
		}
	}
}

func many(int32) int { return 1000 }

var loopback = net.IPv4(127, 0, 0, 1)

func TestDoT_reusesItsConnection(t *testing.T) {
	s, u := serveDoT(t, many, loopback)
	for range 3 {
		q := query("a.example.")
		if m, err := u.Exchange(t.Context(), q); err != nil || m.Id != q.Id {
			t.Fatalf("answer = %v, %v", m, err)
		}
	}
	if n := s.handshakes.Load(); n != 1 {
		t.Errorf("%d handshakes, want 1", n)
	}
	// Closed, it still answers, but keeps nothing.
	_ = u.Close()
	waittest.Recv(t, "the idle connection closed", s.hungUp)
	if _, err := u.Exchange(t.Context(), query("a.example.")); err != nil {
		t.Fatal(err)
	}
	waittest.Recv(t, "the last connection closed", s.hungUp)
	if n := s.handshakes.Load(); n != 2 {
		t.Errorf("%d handshakes, want 2", n)
	}
}

func TestDoT_aDeadConnectionGetsOneFreshTry(t *testing.T) {
	s, u := serveDoT(t, func(conn int32) int {
		if conn == 3 {
			return 0
		}
		return 1
	}, loopback)
	if _, err := u.Exchange(t.Context(), query("a.example.")); err != nil {
		t.Fatal(err)
	}
	waittest.Recv(t, "the first connection closed", s.hungUp)
	if _, err := u.Exchange(t.Context(), query("a.example.")); err != nil {
		t.Fatalf("no fresh try: %v", err)
	}
	waittest.Recv(t, "the second connection closed", s.hungUp)
	if m, err := u.Exchange(t.Context(), query("a.example.")); err == nil {
		t.Errorf("answer = %v, want the error of the one fresh try", m)
	}
	if n := s.handshakes.Load(); n != 3 {
		t.Errorf("%d handshakes, want 3", n)
	}
}

func TestDoT_waitsWhileAllConnectionsAreBusy(t *testing.T) {
	s, u := serveDoT(t, many, loopback)
	for range maxBusyConns {
		u.busy <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if m, err := u.Exchange(ctx, query("a.example.")); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("answer = %v, %v, want the end of its time", m, err)
	}
	if n := s.handshakes.Load(); n != 0 {
		t.Errorf("%d handshakes, want none", n)
	}
	// Each query gives its place back, or the second one would wait for good.
	<-u.busy
	for range 2 {
		if _, err := u.Exchange(t.Context(), query("a.example.")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDoT_theCertificateNamesTheAddress(t *testing.T) {
	for _, ips := range [][]net.IP{nil, {net.IPv4(192, 0, 2, 1)}} {
		s, u := serveDoT(t, many, ips...)
		if m, err := u.Exchange(t.Context(), query("a.example.")); err == nil {
			t.Errorf("answer = %v from a certificate for %v", m, ips)
		}
		if err := Check(t.Context(), u); err == nil || err.Error() != "The upstream's certificate does not name the address." {
			t.Errorf("check = %v", err)
		}
		if n := s.handshakes.Load(); n != 0 {
			t.Errorf("%d handshakes, want none", n)
		}
	}
}

func TestIdleConns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			idle  idleConns
			conns []*dns.Conn
			ends  []net.Conn
		)
		for range maxIdleConns + 1 {
			a, b := net.Pipe()
			conns, ends = append(conns, &dns.Conn{Conn: a}), append(ends, b)
		}
		closed := func(n int) bool {
			// A deadline in the past: an open pipe times out, a closed one ends.
			_ = ends[n].SetReadDeadline(time.Now())
			_, err := ends[n].Read(make([]byte, 1))
			ne, ok := errors.AsType[net.Error](err)
			return !ok || !ne.Timeout()
		}
		for _, c := range conns {
			idle.put(c)
		}
		for n := range conns {
			if want := n == 0; closed(n) != want {
				t.Errorf("beyond the limit: connection %d closed = %v, want %v", n, !want, want)
			}
		}
		if c := idle.take(); c != conns[maxIdleConns] {
			t.Error("not the one used last")
		}
		time.Sleep(idleTimeout - time.Second)
		synctest.Wait()
		if len(idle.conns) != maxIdleConns-1 {
			t.Errorf("%d connections left before their time", len(idle.conns))
		}
		idle.put(conns[maxIdleConns])
		time.Sleep(time.Second)
		synctest.Wait()
		if len(idle.conns) != 1 || !closed(1) || closed(maxIdleConns) {
			t.Errorf("%d connections, want only the one used again", len(idle.conns))
		}
		idle.close()
		if !closed(maxIdleConns) || idle.take() != nil {
			t.Error("still there after close")
		}
	})
}

func TestCheck(t *testing.T) {
	const key = "SECRET"
	for want, fn := range map[string]func(*dns.Msg) (*dns.Msg, error){
		"":                                reply(dns.RcodeNameError), // it does answer
		"The upstream did not answer.":    broken,
		"The upstream answered REFUSED.":  reply(dns.RcodeRefused),
		"The upstream answered HTTP 403.": func(*dns.Msg) (*dns.Msg, error) { return nil, httpStatus(403) },
	} {
		err := Check(t.Context(), &fake{fn: fn})
		if (want == "") != (err == nil) || err != nil && err.Error() != want {
			t.Errorf("check = %v, want %q", err, want)
		}
	}

	srv := httptest.NewTLSServer(http.NotFoundHandler())
	u, err := ParseUpstream(srv.URL + "/" + key)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(t.Context(), u); err == nil || err.Error() != "The upstream's certificate is not trusted." {
		t.Errorf("untrusted: %v", err)
	}
	srv.Close()
	if err := Check(t.Context(), u); err == nil || err.Error() != "The upstream refused the connection." {
		t.Errorf("nobody there: %v", err)
	}

	web := httptest.NewServer(http.NotFoundHandler())
	defer web.Close()
	d := newDoT(netip.MustParseAddrPort(web.Listener.Addr().String()))
	if err := Check(t.Context(), d); err == nil || err.Error() != "The upstream does not speak TLS." {
		t.Errorf("no TLS: %v", err)
	}
}

// closer is an upstream that counts how often it is closed.
type closer struct {
	Upstream
	closed atomic.Int32
}

func (c *closer) Close() error { c.closed.Add(1); return nil }

// gated answers only once released.
type gated struct {
	*fake
	release chan struct{}
}

func (g gated) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return g.fake.Exchange(ctx, q)
}

func TestSetUpstreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := gated{records(t, "a.example. 60 IN A 192.0.2.1"), make(chan struct{})}
		old := &closer{Upstream: g}
		s := newTestServer(old, nil)
		underWay := make(chan *dns.Msg, 1)
		go func() { underWay <- ask(s, query("a.example.")) }()
		synctest.Wait() // it is at the old upstream

		next := &closer{Upstream: records(t, "b.example. 60 IN A 192.0.2.2")}
		s.SetUpstreams([]Upstream{next})
		if old.closed.Load() != 1 || next.closed.Load() != 0 {
			t.Errorf("closed the old one %d times, the new one %d times", old.closed.Load(), next.closed.Load())
		}
		wantAnswer(t, "from the new upstream", ask(s, query("b.example.")), "192.0.2.2 60")
		close(g.release)
		wantAnswer(t, "from the old upstream", <-underWay, "192.0.2.1 60")
	})
}

// A failure on a replaced pool counts too, one of the local upstream never does.
func TestSetUpstreams_failuresCount(t *testing.T) {
	s := newTestServer(&fake{fn: broken}, nil, func(o *Options) {
		o.Local = Local{Upstream: &fake{fn: broken}}
	})
	old := s.up.Load()
	s.SetUpstreams([]Upstream{&fake{fn: reply(dns.RcodeSuccess)}})
	s.noteFailure(old, context.DeadlineExceeded)
	s.noteFailure(s.local, context.DeadlineExceeded)
	if n := s.Stats().Failed; n != 1 {
		t.Errorf("failed = %d, want 1", n)
	}
	if p := s.up.Load(); p == old || p.failures != 0 || p.first != 0 {
		t.Errorf("the new pool starts with %d failures, first %d", p.failures, p.first)
	}
}

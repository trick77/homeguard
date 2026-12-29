package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/config"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/store"
)

const (
	pushHost    = "push.test"
	controlHost = "control.test"
)

// startUpstream serves plain DNS on a free port. It knows pushHost and controlHost, both 127.0.0.1, and counts the
// questions for pushHost.
func startUpstream(t *testing.T) (addr string, asked *atomic.Int64) {
	t.Helper()
	asked = new(atomic.Int64)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg).SetReply(r)
		q := r.Question[0]
		name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		switch name {
		case pushHost, controlHost:
			if name == pushHost {
				asked.Add(1)
			}
			if q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(127, 0, 0, 1),
				})
			}
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	var (
		pc net.PacketConn
		l  net.Listener
	)
	// The port that is free for UDP may be taken for TCP.
	for try := 1; ; try++ {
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
	return pc.LocalAddr().String(), asked
}

func TestNotification_resolvesThroughTheProxyUnseen(t *testing.T) {
	// A proxy of the environment would look the names up itself.
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		t.Setenv(name, "")
	}
	hostResolver := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = hostResolver })

	upstream, asked := startUpstream(t)
	pushed := make(chan string, 8)
	push := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { pushed <- r.Host }))
	t.Cleanup(push.Close)

	env := map[string]string{
		"BACKEND_DATA_DIR":   t.TempDir(),
		"BACKEND_UPSTREAMS":  upstream,
		"BACKEND_SECRET_KEY": strings.Repeat("k", 32),
	}
	cfg, err := config.Load(func(name string) string { return env[name] })
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.Context(), filepath.Join(cfg.DataDir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	a, err := wire(ctx, cfg, st, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	// Only now: wire hashes a password, which takes seconds with -race on a busy machine.
	guard := waittest.Context(t)
	socks, err := dnsproxy.Listen(ctx, []string{"127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := socks.UDP[0].LocalAddr().String()
	wg.Go(func() {
		if err := a.proxy.Run(ctx, socks); err != nil {
			t.Errorf("DNS server: %v", err)
		}
	})
	for _, runner := range a.background {
		wg.Go(func() { runner(ctx) })
	}

	_, port, err := net.SplitHostPort(push.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	target := net.JoinHostPort(pushHost, port)
	c, err := a.incidents.AddChannel(guard, "push", "generic+http://"+target+"/hook")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.incidents.TestChannel(guard, c.ID); err != nil {
		t.Fatalf("sending the notification: %v", err)
	}
	if got := waittest.Recv(t, "the notification", pushed); got != target {
		t.Errorf("the push service was asked as %q, want %q", got, target)
	}
	if asked.Load() == 0 {
		t.Errorf("the upstream was never asked for %s", pushHost)
	}

	// The log is written in order, so once a client's query is in it, one the notification caused would be too.
	// Without it, empty tables would only say that nothing was written yet.
	answer, _, err := new(dns.Client).ExchangeContext(guard, new(dns.Msg).SetQuestion(controlHost+".", dns.TypeA), dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	if len(answer.Answer) != 1 {
		t.Fatalf("the client's query got %v, want one address", answer)
	}
	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := st.DB.QueryRowContext(guard, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	waittest.For(t, "the client's query in the log", func() bool {
		return count(`SELECT count(*) FROM query WHERE name = ?`, controlHost) >= 1
	})
	if n := count(`SELECT count(*) FROM query`); n != 1 {
		t.Errorf("the query log has %d rows, want only the client's", n)
	}
	// By its queries, not only by its row: the notification's lookup would come from this address as well.
	if n := count(`SELECT count(*) FROM device`); n != 1 {
		t.Errorf("%d devices, want only the client", n)
	}
	if n := count(`SELECT coalesce(sum(queries), 0) FROM device`); n != 1 {
		t.Errorf("the devices have %d queries, want only the client's", n)
	}
}

package main

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/authn"
	"github.com/trick77/homeguard/internal/config"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/store"
)

const (
	pushHost    = "push.test"
	controlHost = "control.test"
	emptyHost   = "empty.test"
	brokenHost  = "broken.test"
	lanHost     = "nas.test"
)

// fakeHost is a host's resolver that remembers what it was asked for.
type fakeHost struct {
	addrs map[string]string // by name with its final dot

	mu    sync.Mutex
	asked []string
}

func (h *fakeHost) LookupNetIP(_ context.Context, network, name string) ([]netip.Addr, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = append(h.asked, name)
	if a, err := netip.ParseAddr(h.addrs[name]); err == nil && a.Is4() == (network == "ip4") {
		return []netip.Addr{a}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (h *fakeHost) askedFor(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Contains(h.asked, name)
}

// startUpstream serves plain DNS on a free port. It knows pushHost and controlHost, both 127.0.0.1, and counts the
// questions for pushHost. emptyHost exists without an address, brokenHost fails.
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
		case emptyHost:
		case brokenHost:
			m.Rcode = dns.RcodeServerFailure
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

func TestProcessResolver(t *testing.T) {
	addr, _ := startUpstream(t)
	up, err := dnsproxy.ParseUpstream(addr)
	if err != nil {
		t.Fatal(err)
	}
	proxy := dnsproxy.New(dnsproxy.Options{CacheSize: 100, Log: slog.New(slog.DiscardHandler)})
	proxy.SetUpstreams([]dnsproxy.Upstream{up})
	t.Cleanup(func() { proxy.SetUpstreams(nil) }) // closes its connections
	for _, tc := range []struct {
		name, host string // host: the address the host's resolver has, "" for none
		want       string // "" for not found
		asked      bool   // the host's resolver
	}{
		{pushHost, "192.0.2.1", "127.0.0.1", false}, // though the upstream has no IPv6 address for it
		{lanHost, "192.0.2.2", "192.0.2.2", true},
		{lanHost, "2001:db8::2", "2001:db8::2", true},
		{emptyHost, "192.0.2.3", "192.0.2.3", true},
		{brokenHost, "192.0.2.4", "192.0.2.4", true},
		{"unknown.test", "", "", true},
		{"blocked.test", "0.0.0.0", "", true}, // a filter behind the host's resolver, dialled it would be this host
	} {
		t.Run(tc.name+" "+tc.host, func(t *testing.T) {
			host := &fakeHost{addrs: map[string]string{tc.name + ".": tc.host}}
			got, err := processResolver(proxy, host).LookupHost(waittest.Context(t), tc.name+".")
			if tc.want == "" {
				if dnsErr, ok := errors.AsType[*net.DNSError](err); !ok || !dnsErr.IsNotFound {
					t.Errorf("lookup = %v, %v, want not found", got, err)
				}
			} else if err != nil || !slices.Equal(got, []string{tc.want}) {
				t.Errorf("lookup = %v, %v, want %s", got, err, tc.want)
			}
			if asked := host.askedFor(tc.name + "."); asked != tc.asked {
				t.Errorf("the host's resolver was asked: %v, want %v", asked, tc.asked)
			}
		})
	}
}

func TestResetPassword(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, store.FileName)
	getenv := func(name string) string { return map[string]string{"BACKEND_DATA_DIR": dir}[name] }

	if err := resetPassword(t.Context(), getenv); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without a database: %v, want fs.ErrNotExist", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a database was created: %v", err)
	}

	st, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() }) // open meanwhile, like the running server's
	if err := resetPassword(t.Context(), getenv); !errors.Is(err, authn.ErrNoPassword) {
		t.Errorf("without a password: %v, want ErrNoPassword", err)
	}
	if err := st.SetSetting(t.Context(), "password_hash", "x"); err != nil {
		t.Fatal(err)
	}
	if err := resetPassword(t.Context(), getenv); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.Setting(t.Context(), "password_hash"); ok || err != nil {
		t.Errorf("the password is still there: %v, %v", ok, err)
	}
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
	host := &fakeHost{addrs: map[string]string{pushHost + ".": "192.0.2.1", lanHost + ".": "192.0.2.2"}}
	a, err := wire(ctx, cfg, st, slog.New(slog.DiscardHandler), nil, host)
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
	if host.askedFor(pushHost + ".") {
		t.Errorf("the host's resolver was asked for %s, which the upstream knows", pushHost)
	}
	// Only the host knows this one.
	if got, err := net.DefaultResolver.LookupHost(guard, lanHost); err != nil || !slices.Equal(got, []string{"192.0.2.2"}) {
		t.Errorf("%s = %v, %v, want the host's address", lanHost, got, err)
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

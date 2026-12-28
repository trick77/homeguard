package lan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/neigh"
)

const (
	// childMode makes the test binary play a program instead of running tests.
	childMode = "LAN_TEST_CHILD"
	// stoppedCode is the exit code of a child that SIGTERM ended the orderly way.
	stoppedCode = 5
)

var (
	routers = []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24"), netip.MustParsePrefix("fd7a:6c61:6e00:1::1/64")}
	hosts   = []Host{
		{netip.MustParseAddr("192.168.1.23"), "3c:22:fb:01:02:03"},
		{netip.MustParseAddr("fd7a:6c61:6e00:1::23"), "3c:22:fb:01:02:03"},
		{netip.MustParseAddr("192.168.1.24"), "a4:83:e7:0a:0b:0c"},
	}
)

func TestMain(m *testing.M) {
	mode := os.Getenv(childMode)
	if mode == "" {
		os.Exit(m.Run()) // also inside: see inNamespace
	}
	code, err := play(mode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "child %s: %v\n", mode, err)
		os.Exit(1)
	}
	os.Exit(code)
}

// seen is what the child of TestReexec tells about itself.
type seen struct {
	Inside bool
	Args   []string
	Env    string
	UID    int
	Links  int
}

// play is what the child does. Descriptor 3 is a listener.
func play(mode string) (exitCode int, err error) {
	inherited := os.NewFile(3, "listener")
	if mode == "outer" { // not in the namespace yet
		return Reexec(context.Background(), nil, childEnv("stop", os.Getenv("GOCOVERDIR")), []*os.File{inherited})
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	l, err := net.FileListener(inherited)
	if err != nil {
		return 0, err
	}
	switch mode {
	case "tell":
		links, err := net.Interfaces()
		if err != nil {
			return 0, err
		}
		c, err := l.Accept()
		if err != nil {
			return 0, err
		}
		defer func() { _ = c.Close() }()
		return 7, json.NewEncoder(c).Encode(seen{Inside(), os.Args[1:], os.Getenv("LAN_TEST_VALUE"), os.Getuid(), len(links)})
	case "stop", "die":
		if mode == "die" {
			stop() // no handler: SIGTERM ends it the hard way
			ctx = context.Background()
		}
		c, err := l.Accept()
		if err != nil {
			return 0, err
		}
		defer func() { _ = c.Close() }()
		if _, err := io.WriteString(c, "ready"); err != nil {
			return 0, err
		}
		<-ctx.Done()
		return stoppedCode, nil
	case "forward":
		if _, err := Setup(ctx, routers, nil); err != nil {
			return 0, err
		}
		var lc net.ListenConfig
		server, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		go answer(server, "inside")
		return stoppedCode, Forward(ctx, l, server.Addr().String())
	}
	return 0, errors.New("unknown mode")
}

// answer reads each connection to its end and sends it back behind name.
func answer(l net.Listener, name string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		b, _ := io.ReadAll(c)
		_, _ = fmt.Fprintf(c, "%s: %s", name, b)
		_ = c.Close()
	}
}

// ask is the other side of answer.
func ask(t *testing.T, addr, message string) string {
	t.Helper()
	c := dial(t, addr)
	if _, err := io.WriteString(c, message); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func dial(t *testing.T, addr string) *net.TCPConn {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(waittest.Context(t), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(waittest.HangGuard)); err != nil {
		t.Fatal(err)
	}
	return c.(*net.TCPConn)
}

// listen opens a listener to inherit.
func listen(t *testing.T) (addr string, f *os.File) {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	f, err = l.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return l.Addr().String(), f
}

func childEnv(mode, coverDir string) []string {
	return append(os.Environ(), childMode+"="+mode, "GOCOVERDIR="+coverDir)
}

func needNamespace(t *testing.T) {
	t.Helper()
	if err := Available(); err != nil {
		t.Skip(err)
	}
}

type exit struct {
	code int
	err  error
}

// start runs a child in a mode and returns the channel of its end.
func start(ctx context.Context, t *testing.T, mode string, f *os.File, args ...string) <-chan exit {
	t.Helper()
	env := append(childEnv(mode, t.TempDir()), "LAN_TEST_VALUE=a value")
	exited := make(chan exit, 1)
	go func() {
		code, err := Reexec(ctx, args, env, []*os.File{f})
		exited <- exit{code, err}
	}()
	return exited
}

func wantExit(t *testing.T, exited <-chan exit, code int) {
	t.Helper()
	if got := waittest.Recv(t, "the end of the child", exited); got.err != nil || got.code != code {
		t.Errorf("exit code %d, error %v, want %d", got.code, got.err, code)
	}
}

// waitReady returns once the child in mode stop has its signal handler, in mode die has none any more. The
// connection ends with the child.
func waitReady(t *testing.T, addr string) net.Conn {
	t.Helper()
	c := dial(t, addr)
	if _, err := io.ReadFull(c, make([]byte, len("ready"))); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReexec(t *testing.T) {
	needNamespace(t)
	if Inside() {
		t.Error("inside before Reexec")
	}
	addr, f := listen(t)
	exited := start(waittest.Context(t), t, "tell", f, "-one", "two words")
	var got seen
	if err := json.NewDecoder(dial(t, addr)).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Inside || !slices.Equal(got.Args, []string{"-one", "two words"}) || got.Env != "a value" || got.UID != 0 {
		t.Errorf("child saw %+v", got)
	}
	if got.Links != 1 {
		t.Errorf("%d interfaces in the new namespace, want lo alone", got.Links)
	}
	wantExit(t, exited, 7)
}

func TestReexec_contextEnds(t *testing.T) {
	needNamespace(t)
	addr, f := listen(t)
	ctx, cancel := context.WithCancel(waittest.Context(t))
	defer cancel()
	exited := start(ctx, t, "stop", f)
	waitReady(t, addr)
	cancel()
	wantExit(t, exited, stoppedCode)
}

func TestReexec_childDiesOfSignal(t *testing.T) {
	needNamespace(t)
	addr, f := listen(t)
	ctx, cancel := context.WithCancel(waittest.Context(t))
	defer cancel()
	exited := start(ctx, t, "die", f)
	waitReady(t, addr)
	cancel()
	wantExit(t, exited, 128+int(syscall.SIGTERM))
}

func TestReexec_childDiesWithParent(t *testing.T) {
	needNamespace(t)
	addr, f := listen(t)
	outer := exec.CommandContext(waittest.Context(t), os.Args[0])
	outer.Env = childEnv("outer", t.TempDir())
	outer.ExtraFiles = []*os.File{f}
	if err := outer.Start(); err != nil {
		t.Fatal(err)
	}
	c := waitReady(t, addr)
	if err := outer.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = outer.Wait() // killed
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("read %v, want the end of the child", err)
	}
}

func TestForward_intoNamespace(t *testing.T) {
	needNamespace(t)
	addr, f := listen(t)
	ctx, cancel := context.WithCancel(waittest.Context(t))
	defer cancel()
	exited := start(ctx, t, "forward", f)
	for _, message := range []string{"first", strings.Repeat("long", 1<<18)} {
		if got := ask(t, addr, message); got != "inside: "+message {
			t.Errorf("answer of %d bytes, want %d", len(got), len("inside: "+message))
		}
	}
	cancel()
	wantExit(t, exited, stoppedCode)
}

func TestForward_endsOpenConnections(t *testing.T) {
	var lc net.ListenConfig
	server, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Forward(ctx, l, server.Addr().String()) }()

	dial(t, l.Addr().String())
	accepted, err := server.Accept() // now the pipe is there
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = accepted.Close() }()
	cancel()
	if err := waittest.Recv(t, "the end of Forward", done); err != nil {
		t.Error(err)
	}
}

func TestSetup_refusesOutside(t *testing.T) {
	if _, err := Setup(t.Context(), routers, hosts); err == nil {
		t.Error("changed the network of the host")
	}
}

// inNamespace reports whether the test runs in the namespace. If not, it runs the test again there and the caller
// returns.
func inNamespace(t *testing.T) bool {
	t.Helper()
	if Inside() {
		return true
	}
	needNamespace(t)
	env := append(os.Environ(), "GOCOVERDIR="+t.TempDir())
	code, err := Reexec(waittest.Context(t), []string{"-test.run=^" + t.Name() + "$"}, env, nil)
	if err != nil || code != 0 {
		t.Errorf("in the namespace: exit code %d, error %v, see its output above", code, err)
	}
	return false
}

func TestProbeIPv6(t *testing.T) {
	if !inNamespace(t) { // where Available has passed
		return
	}
	// The namespace's own switch, not the host's.
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/default/disable_ipv6", []byte("1"), 0o600); err != nil {
		t.Skipf("cannot switch IPv6 off here: %v", err)
	}
	err := probeIPv6(exec.CommandContext(waittest.Context(t), "ip", "-batch", "-"))
	if err == nil || !strings.Contains(err.Error(), "needs IPv6, this kernel has it switched off") {
		t.Errorf("error %v, want one that names IPv6", err)
	}
}

func TestSetup(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	ctx := waittest.Context(t)
	l, err := Setup(ctx, routers, hosts)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		exchange(t, h.Addr)
	}
	added := []Host{
		{netip.MustParseAddr("192.168.1.99"), "de:ad:be:01:02:03"},
		{netip.MustParseAddr("fd7a:6c61:6e00:1::99"), "de:ad:be:01:02:03"},
	}
	for _, h := range added {
		for range 2 { // there already the second time
			if err := l.AddAddr(ctx, h.Addr); err != nil {
				t.Fatal(err)
			}
		}
		if err := l.AddNeighbour(ctx, h.Addr, "02:00:00:00:00:01"); err != nil {
			t.Fatal(err)
		}
		if err := l.AddNeighbour(ctx, h.Addr, h.MAC); err != nil {
			t.Fatal(err)
		}
		exchange(t, h.Addr)
	}
	// After the traffic, which must not have changed the table.
	table := neigh.New()
	for _, h := range slices.Concat(hosts, added) {
		if mac, ok := table.Lookup(h.Addr); !ok || mac != h.MAC {
			t.Errorf("neighbour %s: %q, %v, want %s", h.Addr, mac, ok, h.MAC)
		}
	}
}

func TestSetup_errors(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	ctx := waittest.Context(t)
	inside := netip.MustParseAddr("192.168.1.5")
	for name, h := range map[string]Host{
		"other network": {netip.MustParseAddr("10.0.0.5"), "3c:22:fb:01:02:03"},
		"no address":    {netip.Addr{}, "3c:22:fb:01:02:03"},
		"no MAC":        {inside, "nonsense"},
		"long MAC":      {inside, "02:00:5e:10:00:00:00:01"},
	} {
		if _, err := Setup(ctx, routers, []Host{h}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Setup(ctx, routers, nil); err != nil {
		t.Fatal(err)
	}
	// The interface is there: the error has the reason ip gives.
	if _, err := Setup(ctx, routers, nil); err == nil || !strings.Contains(err.Error(), "File exists") {
		t.Errorf("second setup: %v", err)
	}
}

// exchange sends a question from an address to port 53 of the router and an answer back, over UDP and TCP.
func exchange(t *testing.T, from netip.Addr) {
	t.Helper()
	router := routers[slices.IndexFunc(routers, func(p netip.Prefix) bool { return p.Contains(from) })].Addr()
	at := netip.AddrPortFrom(router, 53)
	deadline := time.Now().Add(waittest.HangGuard)

	server, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(at))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	_ = server.SetDeadline(deadline)
	client, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(from, 0)), net.UDPAddrFromAddrPort(at))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	_ = client.SetDeadline(deadline)
	if _, err := client.Write([]byte("question")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 100)
	n, source, err := server.ReadFromUDPAddrPort(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(b[:n]) != "question" || source.Addr().Unmap() != from {
		t.Errorf("router got %q from %s, want it from %s", b[:n], source, from)
	}
	if _, err := server.WriteToUDPAddrPort([]byte("answer"), source); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Read(b); err != nil || string(b[:n]) != "answer" {
		t.Errorf("%s got %q, %v", from, b[:n], err)
	}

	l, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(at))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	_ = l.SetDeadline(deadline)
	d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(from, 0)), Deadline: deadline}
	c, err := d.DialContext(t.Context(), "tcp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = accepted.Close() }()
	if got := accepted.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap(); got != from {
		t.Errorf("TCP connection from %s, want %s", got, from)
	}
}

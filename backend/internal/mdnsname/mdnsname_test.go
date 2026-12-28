package mdnsname

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"
)

const reverseLoopback = "1.0.0.127.in-addr.arpa."

var loopback = netip.MustParseAddr("127.0.0.1")

// The 2 s of production could fire on a stalled machine.
func TestMain(m *testing.M) {
	timeout = waittest.HangGuard
	os.Exit(m.Run())
}

// respond starts a device on the loopback address that hands its first packet
// to reply. The returned channel gets that packet once reply is through.
func respond(t *testing.T, reply func(conn net.PacketConn, from net.Addr, packet []byte)) (port uint16, asked <-chan []byte) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	packets := make(chan []byte, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, maxPacket)
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return // closed by the cleanup
		}
		reply(conn, from, buf[:n])
		packets <- buf[:n]
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		waittest.Done(t, "responder returned", done)
	})
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Port(), packets
}

// answer replies with rcode and one PTR record per target.
func answer(t *testing.T, rcode int, owner string, targets ...string) func(net.PacketConn, net.Addr, []byte) {
	return func(conn net.PacketConn, from net.Addr, packet []byte) {
		q := new(dns.Msg)
		if err := q.Unpack(packet); err != nil {
			t.Errorf("unpack the question: %v", err)
			return
		}
		m := new(dns.Msg).SetRcode(q, rcode)
		for _, target := range targets {
			m.Answer = append(m.Answer, &dns.PTR{
				Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 10},
				Ptr: target,
			})
		}
		out, err := m.Pack()
		if err != nil {
			t.Errorf("pack the answer: %v", err)
			return
		}
		if _, err := conn.WriteTo(out, from); err != nil {
			t.Errorf("send the answer: %v", err)
		}
	}
}

func TestLookup_answers(t *testing.T) {
	tests := []struct {
		name    string
		rcode   int
		owner   string
		targets []string
		want    string
	}{
		{"name", dns.RcodeSuccess, reverseLoopback, []string{`Maxs\032iPhone.local.`}, "Maxs iPhone"},
		{"outside .local", dns.RcodeSuccess, reverseLoopback, []string{"phone.example.com."}, ""},
		{"second one is under .local", dns.RcodeSuccess, reverseLoopback, []string{"phone.example.com.", "phone.local."}, "phone"},
		{"record of another name", dns.RcodeSuccess, "2.0.0.127.in-addr.arpa.", []string{"phone.local."}, ""},
		{"no such name", dns.RcodeNameError, reverseLoopback, nil, ""},
		{"empty answer", dns.RcodeSuccess, reverseLoopback, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, _ := respond(t, answer(t, tt.rcode, tt.owner, tt.targets...))
			name, ok, err := lookup(waittest.Context(t), loopback, port)
			if name != tt.want || ok != (tt.want != "") || err != nil {
				t.Fatalf("lookup = %q, %v, %v, want %q", name, ok, err, tt.want)
			}
		})
	}
}

func TestLookup_largeAnswer(t *testing.T) {
	targets := []string{"phone.local."}
	for range 20 {
		targets = append(targets, strings.Repeat("x", 60)+".local.")
	}
	port, _ := respond(t, answer(t, dns.RcodeSuccess, reverseLoopback, targets...))
	if name, ok, err := lookup(waittest.Context(t), loopback, port); name != "phone" || !ok || err != nil {
		t.Fatalf("lookup = %q, %v, %v, want phone", name, ok, err)
	}
}

func TestLookup_question(t *testing.T) {
	port, asked := respond(t, answer(t, dns.RcodeSuccess, reverseLoopback, "phone.local."))
	if _, _, err := lookup(waittest.Context(t), loopback, port); err != nil {
		t.Fatal(err)
	}
	q := new(dns.Msg)
	if err := q.Unpack(waittest.Recv(t, "question", asked)); err != nil {
		t.Fatal(err)
	}
	want := dns.Question{Name: reverseLoopback, Qtype: dns.TypePTR, Qclass: dns.ClassINET | 0x8000}
	if len(q.Question) != 1 || q.Question[0] != want {
		t.Fatalf("question = %+v, want only %+v", q.Question, want)
	}
}

// The stranger answers first, so without the connected socket its name wins.
func TestLookup_ignoresOtherSenders(t *testing.T) {
	stranger, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stranger.Close() })
	port, _ := respond(t, func(conn net.PacketConn, from net.Addr, packet []byte) {
		answer(t, dns.RcodeSuccess, reverseLoopback, "stranger.local.")(stranger, from, packet)
		answer(t, dns.RcodeSuccess, reverseLoopback, "phone.local.")(conn, from, packet)
	})
	if name, ok, err := lookup(waittest.Context(t), loopback, port); name != "phone" || !ok || err != nil {
		t.Fatalf("lookup = %q, %v, %v, want phone", name, ok, err)
	}
}

func TestLookup_malformed(t *testing.T) {
	port, _ := respond(t, func(conn net.PacketConn, from net.Addr, packet []byte) {
		// The header still promises a question.
		if _, err := conn.WriteTo(packet[:14], from); err != nil {
			t.Errorf("send the answer: %v", err)
		}
	})
	name, ok, err := lookup(waittest.Context(t), loopback, port)
	if name != "" || ok || err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lookup = %q, %v, %v, want a parse error", name, ok, err)
	}
}

func silent(net.PacketConn, net.Addr, []byte) {}

func TestLookup_cancelled(t *testing.T) {
	port, asked := respond(t, silent)
	ctx, cancel := context.WithCancel(waittest.Context(t))
	defer cancel()
	errs := make(chan error, 1)
	go func() {
		_, _, err := lookup(ctx, loopback, port)
		errs <- err
	}()
	waittest.Recv(t, "question", asked)
	cancel()
	if err := waittest.Recv(t, "lookup returned", errs); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want canceled", err)
	}
}

func TestLookup_timeout(t *testing.T) {
	before := timeout
	timeout = 20 * time.Millisecond
	t.Cleanup(func() { timeout = before })
	port, _ := respond(t, silent)
	if name, ok, err := lookup(context.Background(), loopback, port); name != "" || ok || err == nil {
		t.Fatalf("lookup = %q, %v, %v, want an error", name, ok, err)
	}
}

func TestLookup_notAsked(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "169.254.1.2", "fe80::1", "fe80::1%eth0",
		"224.0.0.251", "ff02::fb",
	} {
		ip := netip.MustParseAddr(s)
		if askable(ip.Unmap()) {
			t.Errorf("askable(%s) = true", s)
			continue
		}
		if name, ok, err := Lookup(context.Background(), ip); name != "" || ok || err != nil {
			t.Errorf("Lookup(%s) = %q, %v, %v, want nothing", s, name, ok, err)
		}
	}
	if askable(netip.Addr{}) {
		t.Error("askable(zero address) = true")
	}
	for _, s := range []string{"192.168.1.20", "fd00::20", "2001:db8::20"} {
		if !askable(netip.MustParseAddr(s)) {
			t.Errorf("askable(%s) = false", s)
		}
	}
}

func TestHostName(t *testing.T) {
	tests := []struct{ target, want string }{
		{`Maxs\032iPhone.local.`, "Maxs iPhone"},
		{`Maxs\ iPhone.LOCAL.`, "Maxs iPhone"},
		{`v1\.2.local.`, "v1.2"},
		{`a\\b.local.`, `a\b`},
		{`K\195\188che.local.`, "Küche"},
		{`bad\255byte.local.`, "badbyte"},
		{`a\010\027b.local.`, "ab"},
		{`\000\007.local.`, ""},
		{`\032.local.`, ""},
		{"local.", ""},
		{".", ""},
		{"", ""},
		{"phone.notlocal.", ""},
		{`phone\.local.`, ""},
		{strings.Repeat("ü", 100) + ".local.", strings.Repeat("ü", 80)},
	}
	for _, tt := range tests {
		if got := hostName(tt.target); got != tt.want {
			t.Errorf("hostName(%q) = %q, want %q", tt.target, got, tt.want)
		}
	}
}

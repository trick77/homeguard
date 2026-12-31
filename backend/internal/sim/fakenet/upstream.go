// Package fakenet is the internet of the traffic simulator: a DNS server that answers for the names of a simulated
// world, and an HTTP handler that serves its block lists and takes the notifications.
package fakenet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/sim/world"
)

const (
	ttl      = 60   // seconds, of every record
	ednsSize = 1232 // bytes of UDP payload, offered in the OPT record

	bindTries = 20
)

// Upstream is a DNS server (UDP and TCP on the same port) that knows only the world.
type Upstream struct {
	addr  string
	close func() error
}

// ListenUpstream starts a server for w on addr. Port 0 picks a port that is free for both UDP and TCP.
func ListenUpstream(w *world.World, addr string) (*Upstream, error) {
	pc, l, err := bind(addr)
	if err != nil {
		return nil, err
	}
	h := dns.HandlerFunc(func(rw dns.ResponseWriter, req *dns.Msg) {
		_ = rw.WriteMsg(Answer(w, req)) // a client that is gone needs no answer
	})
	return start(pc.LocalAddr().String(), &dns.Server{PacketConn: pc, Handler: h}, &dns.Server{Listener: l, Handler: h})
}

// ListenEncrypted starts a server for w that takes DNS over TLS alone, on addr. The certificate it returns, in PEM, is
// its own and names the address: only who is told to trust it can ask.
func ListenEncrypted(w *world.World, addr string) (*Upstream, []byte, error) {
	at, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("fakenet: DNS address: %w", err)
	}
	cert, trust, err := certificate(at.Addr())
	if err != nil {
		return nil, nil, fmt.Errorf("fakenet: certificate: %w", err)
	}
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("fakenet: listen for encrypted DNS: %w", err)
	}
	u, err := start(l.Addr().String(), &dns.Server{
		Listener: tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}),
		Handler: dns.HandlerFunc(func(rw dns.ResponseWriter, req *dns.Msg) {
			_ = rw.WriteMsg(Answer(w, req))
		}),
	})
	return u, trust, err
}

// certificate makes a self-signed one for ip.
func certificate(ip netip.Addr) (cert tls.Certificate, trust []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "simulated resolver"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		IPAddresses: []net.IP{ip.AsSlice()}, BasicConstraintsValid: true, IsCA: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// start runs servers, which are one upstream at addr, and closes what they listen on when one does not start.
func start(addr string, servers ...*dns.Server) (*Upstream, error) {
	var (
		wg      sync.WaitGroup
		started = make(chan error, 2*len(servers)) // nil from a server that runs, its result when it ends
		served  = make([]error, len(servers))
	)
	for i, s := range servers {
		s.NotifyStartedFunc = func() { started <- nil }
		wg.Go(func() {
			served[i] = s.ActivateAndServe()
			started <- served[i]
		})
	}
	// Shutdown refuses a server that has not started yet, so nobody gets an Upstream before both have.
	for range servers {
		if err := <-started; err != nil {
			for _, s := range servers {
				if s.PacketConn != nil {
					_ = s.PacketConn.Close()
				}
				if s.Listener != nil {
					_ = s.Listener.Close()
				}
			}
			wg.Wait()
			return nil, fmt.Errorf("fakenet: serve DNS on %s: %w", addr, err)
		}
	}

	return &Upstream{
		addr: addr,
		close: sync.OnceValue(func() error {
			var errs []error
			for _, s := range servers {
				errs = append(errs, s.Shutdown())
			}
			wg.Wait()
			if err := errors.Join(append(errs, served...)...); err != nil {
				return fmt.Errorf("fakenet: stop DNS: %w", err)
			}
			return nil
		}),
	}, nil
}

// bind opens addr for UDP and TCP.
func bind(addr string) (net.PacketConn, net.Listener, error) {
	want, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("fakenet: DNS address: %w", err)
	}
	var lc net.ListenConfig
	for try := 1; ; try++ {
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("fakenet: listen for DNS: %w", err)
		}
		l, err := lc.Listen(context.Background(), "tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, l, nil
		}
		_ = pc.Close()
		// The UDP port the kernel picks may be taken on TCP: another try gets another one.
		if want.Port() != 0 || try == bindTries {
			return nil, nil, fmt.Errorf("fakenet: listen for DNS: %w", err)
		}
	}
}

// Addr returns the address the server listens on, "127.0.0.1:<port>".
func (u *Upstream) Addr() string { return u.addr }

// Close stops the server, UDP and TCP, and waits for both. Further calls return the result of the first.
func (u *Upstream) Close() error { return u.close() }

// Answer returns the world's reply to req: addresses for the names that exist, names for the addresses of its devices,
// NXDOMAIN for the rest.
func Answer(w *world.World, req *dns.Msg) *dns.Msg {
	m := new(dns.Msg).SetReply(req)
	m.Authoritative = true
	m.RecursionAvailable = true
	if req.IsEdns0() != nil {
		m.SetEdns0(ednsSize, false)
	}
	if len(req.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		return m
	}
	q := req.Question[0]
	if q.Qclass != dns.ClassINET {
		m.Rcode = dns.RcodeRefused
		return m
	}

	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: ttl}
	if q.Qtype == dns.TypePTR {
		if addr, ok := reverseAddr(name); ok {
			if host, ok := w.PTR(addr); ok {
				m.Answer = []dns.RR{&dns.PTR{Hdr: hdr, Ptr: dns.Fqdn(host)}}
				return m
			}
		}
	}
	v4, v6, exists := addrs(w, name)
	switch {
	case v4.IsValid() && q.Qtype == dns.TypeA:
		m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: v4.AsSlice()}}
	case v6.IsValid() && q.Qtype == dns.TypeAAAA:
		m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: v6.AsSlice()}}
	default:
		if !exists {
			m.Rcode = dns.RcodeNameError
		}
		m.Ns = []dns.RR{soa(name)}
	}
	return m
}

// addrs returns the addresses of a normalized name, in the home network or on the internet; v6 is the zero Addr for a
// device that has none. ok is false for a name that does not exist.
func addrs(w *world.World, name string) (v4, v6 netip.Addr, ok bool) {
	if name == world.LocalDomain || strings.HasSuffix(name, "."+world.LocalDomain) {
		return w.LocalAddr(name)
	}
	if !w.Exists(name) {
		return netip.Addr{}, netip.Addr{}, false
	}
	if name == world.Rebind {
		return world.Router4, netip.Addr{}, true
	}
	return world.Addr4(name), world.Addr6(name), true
}

// soa returns the record a proxy needs to cache a negative answer, owned by the name's last label.
func soa(name string) dns.RR {
	owner := "."
	if labels := dns.SplitDomainName(name); len(labels) > 0 {
		owner = labels[len(labels)-1] + "."
	}
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: owner, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:      "ns.invalid.",
		Mbox:    "hostmaster.invalid.",
		Serial:  1,
		Refresh: ttl,
		Retry:   ttl,
		Expire:  ttl,
		Minttl:  ttl,
	}
}

// reverseAddr returns the address a normalized name below in-addr.arpa or ip6.arpa stands for.
func reverseAddr(name string) (netip.Addr, bool) {
	if rest, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		labels := strings.Split(rest, ".")
		slices.Reverse(labels)
		addr, err := netip.ParseAddr(strings.Join(labels, "."))
		return addr, err == nil && addr.Is4()
	}
	if rest, ok := strings.CutSuffix(name, ".ip6.arpa"); ok {
		nibbles := strings.Split(rest, ".")
		if len(nibbles) != 32 {
			return netip.Addr{}, false
		}
		slices.Reverse(nibbles)
		b, err := hex.DecodeString(strings.Join(nibbles, ""))
		if err != nil {
			return netip.Addr{}, false
		}
		return netip.AddrFromSlice(b)
	}
	return netip.Addr{}, false
}

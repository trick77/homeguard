package dnsproxy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

const (
	benchNames = 512
	// benchTTL outlasts any run: an answer that expires on the way would be measured as a miss.
	benchTTL = 24 * 60 * 60
)

// benchUpstream answers every name with a CNAME and addrs addresses behind it.
type benchUpstream struct {
	plain
	addrs uint8
	calls atomic.Int64
}

func (u *benchUpstream) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	u.calls.Add(1)
	name := q.Question[0].Name
	edge := "edge." + name + "cdn.example.net."
	m := new(dns.Msg).SetReply(q)
	m.Answer = append(m.Answer, &dns.CNAME{
		Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: benchTTL},
		Target: edge,
	})
	for i := range u.addrs {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: edge, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: benchTTL},
			A:   net.IPv4(192, 0, 2, i+1),
		})
	}
	m.SetEdns0(ednsSize, false)
	return m, nil
}

// packingWriter packs answers as dns.Server's writer does, but into one buffer and without a socket.
type packingWriter struct {
	dns.ResponseWriter
	client net.Addr
	buf    []byte
}

func newPackingWriter() *packingWriter {
	return &packingWriter{
		client: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 5000},
		buf:    make([]byte, dns.DefaultMsgSize), // PackBuffer goes by the length, not the capacity
	}
}

func (w *packingWriter) RemoteAddr() net.Addr { return w.client }

func (w *packingWriter) WriteMsg(m *dns.Msg) error {
	_, err := m.PackBuffer(w.buf)
	return err
}

func benchQueries() []*dns.Msg {
	qs := make([]*dns.Msg, benchNames)
	for i := range qs {
		qs[i] = new(dns.Msg).SetQuestion(fmt.Sprintf("www%d.example.com.", i), dns.TypeA)
		qs[i].SetEdns0(ednsSize, false)
	}
	return qs
}

// BenchmarkServeHit is the whole handler for a cached name, the packing of the answer included.
func BenchmarkServeHit(b *testing.B) {
	for _, addrs := range []uint8{2, 8} {
		up := &benchUpstream{addrs: addrs}
		s := New(Options{
			Upstreams: []Upstream{up}, CacheSize: 10000, Matcher: blockNothing{}, Log: slog.New(slog.DiscardHandler),
		})
		w := newPackingWriter()
		for _, q := range benchQueries() {
			s.ServeDNS(w, q)
		}
		onlyHits := func(b *testing.B) {
			b.Helper()
			if n := up.calls.Load(); n != benchNames {
				b.Fatalf("%d upstream queries for %d names, want one each", n, benchNames)
			}
		}
		b.Run(fmt.Sprintf("addrs=%d/serial", addrs), func(b *testing.B) {
			w, qs := newPackingWriter(), benchQueries()
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				s.ServeDNS(w, qs[i%benchNames])
			}
			onlyHits(b)
		})
		b.Run(fmt.Sprintf("addrs=%d/parallel", addrs), func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				w, qs := newPackingWriter(), benchQueries()
				for i := 0; pb.Next(); i++ {
					s.ServeDNS(w, qs[i%benchNames])
				}
			})
			onlyHits(b)
		})
	}
}

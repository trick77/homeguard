package main

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/dnsproxy"
)

const (
	// proxyShare is the proxy's part of a lookup: net's resolver gives up after 5 s by default, and with dead upstreams
	// the host's resolver needs what is left.
	proxyShare = 3 * time.Second
	hostTTL    = 10 // seconds, of an address from the host's resolver
)

// hostResolver is the part of net.Resolver that answers for the host.
type hostResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// processResolver is the resolver for what takes no other than net.DefaultResolver, the notification library.
// It asks the proxy first: the host's resolver is often this server, so a channel's host would be filtered by the
// default policy and logged as a device's query, and a list naming it would silence the alarms.
// Only for a name the proxy has no address for it asks host: names of its hosts file and, without a configured local
// domain, those of the LAN are known to nobody else. Such a lookup may come back to this server as an ordinary client's.
func processResolver(proxy *dnsproxy.Server, host hostResolver) *net.Resolver {
	return dnsproxy.NewResolver(func(ctx context.Context, req *dns.Msg) *dns.Msg {
		pctx, cancel := context.WithTimeout(ctx, proxyShare)
		defer cancel()
		m := proxy.AnswerUnfiltered(pctx, req)
		if len(req.Question) != 1 || knownToProxy(pctx, proxy, req, m) {
			return m
		}
		if fromHost := askHost(ctx, host, req); fromHost != nil {
			return fromHost
		}
		return m
	})
}

// knownToProxy says whether m, the proxy's answer to req, stands: it is about no address, or the name has one, if only
// of the other family. Most names have no IPv6 address, that alone must not send them to the host's resolver.
func knownToProxy(ctx context.Context, proxy *dnsproxy.Server, req, m *dns.Msg) bool {
	q := req.Question[0]
	other := dns.TypeAAAA
	switch q.Qtype {
	case dns.TypeA:
	case dns.TypeAAAA:
		other = dns.TypeA
	default:
		return true
	}
	if holds(m, q.Qtype) {
		return true
	}
	if m.Rcode == dns.RcodeNameError {
		return false // of either family
	}
	return holds(proxy.AnswerUnfiltered(ctx, new(dns.Msg).SetQuestion(q.Name, other)), other)
}

// holds says whether m has a record of type qtype.
func holds(m *dns.Msg, qtype uint16) bool {
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == qtype {
			return true
		}
	}
	return false
}

// askHost is the answer to req, a question for addresses, from the host's resolver, nil when that has none.
func askHost(ctx context.Context, host hostResolver, req *dns.Msg) *dns.Msg {
	q := req.Question[0]
	network := "ip4"
	if q.Qtype == dns.TypeAAAA {
		network = "ip6"
	}
	addrs, err := host.LookupNetIP(ctx, network, q.Name)
	if err != nil {
		return nil // the proxy's answer says as much
	}
	m := new(dns.Msg).SetReply(req)
	m.RecursionAvailable = true
	for _, a := range addrs {
		a = a.Unmap()
		if a.IsUnspecified() {
			continue // a filter's placeholder, often this server's own: dialled, it is this host
		}
		h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: hostTTL}
		switch {
		case q.Qtype == dns.TypeA && a.Is4():
			m.Answer = append(m.Answer, &dns.A{Hdr: h, A: a.AsSlice()})
		case q.Qtype == dns.TypeAAAA && a.Is6():
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: h, AAAA: a.AsSlice()})
		}
	}
	if len(m.Answer) == 0 {
		return nil
	}
	return m
}

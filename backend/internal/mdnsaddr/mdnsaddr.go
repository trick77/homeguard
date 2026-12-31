// Package mdnsaddr finds out which MAC is behind an IPv6 address the neighbour table does not hold: one from a prefix
// that another router in the home announces. The devices tell their addresses themselves, by multicast DNS, and do so
// from their link-local address, whose MAC the table has.
package mdnsaddr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/trick77/ship/kit/logging"

	"github.com/trick77/homeguard/internal/neigh"
)

const (
	lookEvery = 5 * time.Minute
	// wakeAfter is how long a new device waits for the round that may tell who it is, and how far such rounds are apart
	// at least: whoever makes up addresses must not make homeguard flood the network.
	wakeAfter = time.Minute

	maxTypes = 64 // of services asked for per round
	maxHosts = 64 // per device
	maxAddrs = 64 // per device
	maxPeers = 512
)

const (
	browse     = "_services._dns-sd._udp.local."
	sleepProxy = "_sleep-proxy._udp.local."

	castService = "_googlecast._tcp.local."
)

// types are what nearly every device has one of. The rest a round learns from the answers to browse.
var types = []string{
	browse, sleepProxy, "_airplay._tcp.local.", "_androidtvremote2._tcp.local.", "_companion-link._tcp.local.",
	castService, "_hap._tcp.local.", "_http._tcp.local.", "_hue._tcp.local.", "_ipp._tcp.local.",
	"_matter._tcp.local.", "_sonos._tcp.local.", "_spotify-connect._tcp.local.",
}

// link is multicast DNS on one interface.
type link interface {
	// ask sends a question to the group, and to a device's link-local address too when that is valid.
	ask(name string, qtype uint16, to netip.Addr) error
	// listen hands over what comes from link-local addresses, without their zone, until wait is over or ctx ends.
	listen(ctx context.Context, wait time.Duration, heard func(from netip.Addr, m *dns.Msg))
	close()
}

// Options configures a Finder.
type Options struct {
	// Interfaces returns the indexes of those the home network is behind.
	Interfaces func(context.Context) ([]int, error)
	// Neighbours is neigh.List.
	Neighbours func() ([]neigh.Neighbour, error)
	// Found is told the MAC behind each address after a round, on Run's goroutine; "" for one that two devices claim.
	Found func(context.Context, map[netip.Addr]string) error
	Log   *slog.Logger
}

// Finder asks around who has which address. Safe for concurrent use.
type Finder struct {
	opt  Options
	open func(index int) (link, error)
	wait time.Duration // for the answers to each step of a round
	wake chan struct{}
	// aliases are the addresses told in the last round under a name that does not show whose it is. Run's alone.
	aliases map[netip.Addr]string
	// proxies are the MACs that ever said to answer for sleeping devices: the packet that says so gets lost at times, and
	// a merge cannot be undone. Run's alone.
	proxies map[string]bool
}

// New returns a Finder that asks nobody until Run.
func New(o Options) *Finder {
	return &Finder{
		opt: o, open: openLink, wait: 2 * time.Second, wake: make(chan struct{}, 1), proxies: map[string]bool{},
	}
}

// Wake asks for a round soon: a device appeared that has no MAC. It never blocks.
func (f *Finder) Wake() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// Run asks around until ctx ends.
func (f *Finder) Run(ctx context.Context) {
	failed := false
	for {
		err := f.round(ctx)
		if ctx.Err() != nil {
			return
		}
		// Once, and no warning: a network without IPv6 can never do it, and nothing is wrong there.
		if err != nil && !failed {
			f.opt.Log.Info("asking the home network's devices for their addresses failed", logging.Err(err))
		}
		failed = err != nil
		if !f.pause(ctx) {
			return
		}
	}
}

// pause waits for the next round, false when ctx ended.
func (f *Finder) pause(ctx context.Context) bool {
	next, soon := time.NewTimer(lookEvery), time.NewTimer(wakeAfter)
	defer next.Stop()
	defer soon.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-soon.C:
	}
	select {
	case <-ctx.Done():
		return false
	case <-next.C:
	case <-f.wake:
	}
	return true
}

func (f *Finder) round(ctx context.Context) error {
	interfaces, err := f.opt.Interfaces(ctx)
	if err != nil {
		return fmt.Errorf("find the home network's interfaces: %w", err)
	}
	var errs []error
	heard := map[int]*answers{}
	for _, index := range interfaces {
		a, err := f.askAround(ctx, index)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		heard[index] = a
	}
	if ctx.Err() != nil || len(heard) == 0 {
		return errors.Join(errs...)
	}
	// Only now: asking the devices made the host look up their MACs.
	neighbours, err := f.opt.Neighbours()
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("read the neighbour table: %w", err))...)
	}
	if err := f.opt.Found(ctx, f.owners(heard, neighbours)); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// askAround asks who offers what, then each of those for the addresses of its names.
func (f *Finder) askAround(ctx context.Context, index int) (*answers, error) {
	l, err := f.open(index)
	if err != nil {
		return nil, err
	}
	defer l.close()
	a := &answers{peers: map[netip.Addr]*peer{}, types: map[string]bool{}}
	asked := map[string]bool{}
	for _, name := range types {
		asked[name] = true
		err = errors.Join(err, l.ask(name, dns.TypePTR, netip.Addr{}))
	}
	if err != nil {
		return nil, fmt.Errorf("ask by multicast: %w", err)
	}
	l.listen(ctx, f.wait, a.add)
	more := false
	for name := range a.types {
		if !asked[name] && len(asked) < maxTypes {
			asked[name], more = true, true
			_ = l.ask(name, dns.TypePTR, netip.Addr{})
		}
	}
	if more {
		l.listen(ctx, f.wait, a.add)
	}
	// Twice: a lost answer would leave an address without its device for a round.
	for range 2 {
		_ = l.ask(sleepProxy, dns.TypePTR, netip.Addr{})
		for from, p := range a.peers {
			for host := range p.hosts {
				_ = l.ask(host, dns.TypeAAAA, from)
			}
		}
		l.listen(ctx, f.wait, a.add)
	}
	return a, nil
}

// answers are what the devices on one interface told in a round.
type answers struct {
	peers map[netip.Addr]*peer // by link-local address
	types map[string]bool      // of services somebody has
}

type peer struct {
	hosts map[string][]netip.Addr // the names it offers services under, with the addresses it told of them
	cast  map[string]bool         // those it can be cast to under
	// proxy is set for one that answers for sleeping devices, too.
	proxy bool
}

func (a *answers) add(from netip.Addr, m *dns.Msg) {
	if !m.Response {
		return
	}
	p := a.peers[from]
	if p == nil {
		if len(a.peers) >= maxPeers {
			return
		}
		p = &peer{hosts: map[string][]netip.Addr{}, cast: map[string]bool{}}
		a.peers[from] = p
	}
	records := slices.Concat(m.Answer, m.Extra)
	for _, rr := range records { // first the names, then what they stand for
		if rr.Header().Ttl == 0 {
			continue // it takes the record back
		}
		switch rr := rr.(type) {
		case *dns.PTR:
			name := dns.CanonicalName(rr.Hdr.Name)
			if name == browse && len(a.types) < maxTypes {
				a.types[dns.CanonicalName(rr.Ptr)] = true
			}
			if name == sleepProxy || dns.CanonicalName(rr.Ptr) == sleepProxy {
				p.proxy = true
			}
		case *dns.SRV:
			host := dns.CanonicalName(rr.Target)
			if _, ok := p.hosts[host]; !ok && len(p.hosts) < maxHosts && strings.HasSuffix(host, ".local.") {
				p.hosts[host] = nil
			}
			if _, ok := p.hosts[host]; ok && strings.HasSuffix(dns.CanonicalName(rr.Hdr.Name), "."+castService) {
				p.cast[host] = true
			}
		case *dns.AAAA:
			// Its own name, whatever the limit: a hub has many others.
			host := dns.CanonicalName(rr.Hdr.Name)
			if ip, ok := netip.AddrFromSlice(rr.AAAA); ok && ip == from && p.hosts[host] == nil {
				p.hosts[host] = []netip.Addr{ip}
			}
		}
	}
	for _, rr := range records {
		aaaa, ok := rr.(*dns.AAAA)
		if !ok || aaaa.Hdr.Ttl == 0 {
			continue
		}
		host := dns.CanonicalName(aaaa.Hdr.Name)
		addrs, known := p.hosts[host]
		ip, valid := netip.AddrFromSlice(aaaa.AAAA)
		if known && valid && !slices.Contains(addrs, ip) && len(addrs) < maxAddrs {
			p.hosts[host] = append(addrs, ip)
		}
	}
}

// owners returns the MAC behind each address that is told of by its own device. A name is a device's own when the
// link-local address it answers from is one of the name's: an Apple TV or a HomePod answers for those asleep as well, and
// would get their addresses, and a hub for the sensors and locks behind it. Cast devices, TVs above all, have a second
// name without that address. That one counts when its device also has a name of its own, is known not to answer for the
// sleeping, and tells the same twice in a row. An address two devices claim is nobody's, its MAC is "".
func (f *Finder) owners(heard map[int]*answers, neighbours []neigh.Neighbour) map[netip.Addr]string {
	type at struct {
		index int
		ip    netip.Addr
	}
	macs := map[at]string{}
	for _, n := range neighbours {
		macs[at{n.Interface, n.IP}] = n.MAC
	}
	found, aliases := map[netip.Addr]string{}, map[netip.Addr]string{}
	claims, disputed := map[netip.Addr]string{}, map[netip.Addr]bool{}
	claim := func(ip netip.Addr, mac string, sure bool) {
		if had, ok := claims[ip]; ok && had != mac {
			disputed[ip] = true
		}
		claims[ip] = mac
		if sure {
			found[ip] = mac
		}
	}
	for index, a := range heard {
		for from, p := range a.peers {
			mac, ok := macs[at{index, from}]
			if !ok {
				continue
			}
			var own, other []netip.Addr
			for host, addrs := range p.hosts {
				if slices.Contains(addrs, from) {
					own = append(own, addrs...)
				} else if p.cast[host] {
					other = append(other, addrs...)
				}
			}
			for _, ip := range own {
				if usable(ip) {
					claim(ip, mac, true)
				}
			}
			if p.proxy && len(f.proxies) < maxPeers {
				f.proxies[mac] = true
			}
			if len(own) == 0 || p.proxy || f.proxies[mac] {
				continue
			}
			for _, ip := range other {
				if !usable(ip) {
					continue
				}
				aliases[ip] = mac
				claim(ip, mac, f.aliases[ip] == mac)
			}
		}
	}
	for ip := range disputed {
		found[ip] = ""
		delete(aliases, ip)
	}
	f.aliases = aliases
	return found
}

// usable leaves out what is no device's own on the whole network.
func usable(ip netip.Addr) bool {
	return ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast()
}

var group = netip.MustParseAddr("ff02::fb")

const port = 5353

// socket is a link on the real network. It is bound to the port of multicast DNS, shared with a responder the host may
// have: some devices answer the group only, whoever asked.
type socket struct {
	conn *net.UDPConn
	zone string
}

func openLink(index int) (link, error) {
	i, err := net.InterfaceByIndex(index)
	if err != nil {
		return nil, fmt.Errorf("interface %d: %w", index, err)
	}
	conn, err := net.ListenMulticastUDP("udp6", i, net.UDPAddrFromAddrPort(netip.AddrPortFrom(group, port)))
	if err != nil {
		return nil, fmt.Errorf("listen for multicast DNS on %s: %w", i.Name, err)
	}
	return &socket{conn: conn, zone: i.Name}, nil
}

func (s *socket) ask(name string, qtype uint16, to netip.Addr) error {
	q := new(dns.Msg).SetQuestion(name, qtype)
	q.Id, q.RecursionDesired = 0, false // RFC 6762 18.1
	b, err := q.Pack()
	if err != nil {
		return err
	}
	if to.IsValid() {
		_, _ = s.conn.WriteToUDPAddrPort(b, netip.AddrPortFrom(to.WithZone(s.zone), port))
	}
	_, err = s.conn.WriteToUDPAddrPort(b, netip.AddrPortFrom(group.WithZone(s.zone), port))
	return err
}

func (s *socket) listen(ctx context.Context, wait time.Duration, heard func(netip.Addr, *dns.Msg)) {
	_ = s.conn.SetReadDeadline(time.Now().Add(wait))
	stop := context.AfterFunc(ctx, func() { _ = s.conn.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 9000) // RFC 6762 17
	for ctx.Err() == nil {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		// The socket hears other interfaces, too.
		if !from.Addr().IsLinkLocalUnicast() || from.Addr().Zone() != s.zone || from.Port() != port {
			continue
		}
		m := new(dns.Msg)
		if m.Unpack(buf[:n]) == nil {
			heard(from.Addr().WithZone(""), m)
		}
	}
}

func (s *socket) close() { _ = s.conn.Close() }

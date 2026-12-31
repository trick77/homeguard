// Package identify finds out what a device is by asking the device itself: its Bonjour services, UPnP, NetBIOS, a few
// TCP ports and its web page. It sends only what the owner asked for with a click, and only into the home network.
//
// All a device answers is its own claim: to be shown, never to recognise it by.
package identify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/neigh"
)

// ErrRunning is returned while the device is still being asked.
var ErrRunning = errors.New("this device is being asked already")

// Where a claim comes from.
const (
	SourceBonjour = "bonjour"
	SourceUPnP    = "upnp"
	SourceNetBIOS = "netbios"
	SourceWeb     = "web"
)

const (
	// total bounds a run; each step has a shorter limit of its own.
	total       = 8 * time.Second
	stepTimeout = 2 * time.Second

	maxClaims = 20
)

// Claim is what a device says it is. At least one of Name, Maker and Model is set.
type Claim struct {
	Source string
	Name   string
	Maker  string
	Model  string
}

// Port is a TCP port that took a connection.
type Port struct {
	Port    uint16
	Service string // usually behind it
}

// Result is what came out of a run.
type Result struct {
	// Asked are the addresses something was sent to. None: the device is not in a network this host is in.
	Asked []netip.Addr
	// Answered is whether anything came back, a refused connection too.
	Answered bool
	Claims   []Claim
	Services []string // Bonjour's, as "_airplay._tcp", sorted
	MAC      string   // what NetBIOS says it is, "" for unknown
	Ports    []Port   // ascending
}

// ports are the well-known ones; tests move them.
type ports struct {
	bonjour, ssdp, netbios, web uint16
	tcp                         []Port
}

var realPorts = ports{
	bonjour: 5353, ssdp: 1900, netbios: 137, web: 80,
	tcp: []Port{
		{22, "SSH"},
		{80, "Web page"},
		{443, "Web page, encrypted"},
		{445, "Windows file sharing"},
		{554, "Camera stream"},
		{631, "Printer"},
		{7000, "AirPlay"},
		{8009, "Google Cast"},
		{9100, "Printer"},
		{62078, "Apple device"},
	},
}

// Prober asks devices. Safe for concurrent use.
type Prober struct {
	ports   ports
	targets func(ips []netip.Addr) ([]netip.Addr, error) // those of a device's addresses to ask

	mu      sync.Mutex
	running map[int64]struct{}
}

// New returns a Prober for this host's networks.
func New() *Prober {
	return &Prober{ports: realPorts, targets: inNetwork, running: map[int64]struct{}{}}
}

func inNetwork(ips []netip.Addr) ([]netip.Addr, error) {
	n, err := readNetwork()
	return n.targets(ips), err
}

// Identify asks the device with this id at its addresses, the most recent one first. ErrRunning when it is being asked
// already.
func (p *Prober) Identify(ctx context.Context, id int64, ips []netip.Addr) (Result, error) {
	p.mu.Lock()
	_, busy := p.running[id]
	p.running[id] = struct{}{}
	p.mu.Unlock()
	if busy {
		return Result{}, ErrRunning
	}
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.running, id)
	}()

	r := run{ports: p.ports}
	var err error
	if r.out.Asked, err = p.targets(ips); err != nil {
		return Result{}, fmt.Errorf("identify device: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	var wg sync.WaitGroup
	for _, ip := range r.out.Asked {
		wg.Go(func() { r.bonjour(ctx, ip) })
		wg.Go(func() { r.upnp(ctx, ip) })
		wg.Go(func() { r.web(ctx, ip) })
		if ip.Is4() { // NetBIOS knows no other
			wg.Go(func() { r.netbios(ctx, ip) })
		}
		for _, port := range p.ports.tcp {
			wg.Go(func() { r.connect(ctx, ip, port) })
		}
	}
	wg.Wait()
	return r.result(), nil
}

// run collects what the steps of one run find.
type run struct {
	ports ports

	mu      sync.Mutex
	out     Result
	telling int // of the Bonjour claims in out
}

func (r *run) answered() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.out.Answered = true
}

func (r *run) claim(c Claim) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.add(c)
}

// add is claim with mu held.
func (r *run) add(c Claim) {
	r.out.Answered = true
	if c.Name == "" && c.Maker == "" && c.Model == "" || slices.Contains(r.out.Claims, c) {
		return
	}
	r.out.Claims = append(r.out.Claims, c)
}

// result is the outcome in an order that does not depend on who answered first.
func (r *run) result() Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.out
	slices.SortFunc(out.Claims, func(a, b Claim) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Model, b.Model),
			cmp.Compare(a.Maker, b.Maker))
	})
	out.Claims = out.Claims[:min(len(out.Claims), maxClaims)]
	slices.Sort(out.Services)
	out.Services = slices.Compact(out.Services)
	slices.SortFunc(out.Ports, func(a, b Port) int { return cmp.Compare(a.Port, b.Port) })
	out.Ports = slices.Compact(out.Ports)
	return out
}

// network is what this host is connected to.
type network struct {
	prefixes   []netip.Prefix // of its interfaces, with its own address in each
	neighbours map[netip.Addr]bool
}

func readNetwork() (network, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return network{}, err
	}
	n := network{neighbours: map[netip.Addr]bool{}}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			n.prefixes = append(n.prefixes, p)
		}
	}
	// Without the table the prefixes still count.
	neighbours, _ := neigh.List()
	for _, each := range neighbours {
		n.neighbours[each.IP] = true
	}
	return n, nil
}

// targets are the addresses to ask: the first IPv4 and the first IPv6 one that may be. One of each is enough, the
// others are the same device's.
func (n network) targets(ips []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, v4 := range []bool{true, false} {
		i := slices.IndexFunc(ips, func(ip netip.Addr) bool { return ip.Unmap().Is4() == v4 && n.reaches(ip.Unmap()) })
		if i >= 0 {
			out = append(out, ips[i].Unmap())
		}
	}
	return out
}

// reaches reports whether ip is a device in the home network. An IPv6 address in no network of this host is not: it is
// often one from a prefix that some other box in the home announces, and what is sent there leaves through the default
// route, to the provider. A private IPv4 one may be behind another router of the home.
func (n network) reaches(ip netip.Addr) bool {
	// Link-local needs a zone, which nobody noted.
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	onLink := false
	for _, p := range n.prefixes {
		if p.Addr() == ip {
			return false // this host itself
		}
		onLink = onLink || p.Contains(ip)
	}
	return onLink || n.neighbours[ip] || ip.Is4() && ip.IsPrivate()
}

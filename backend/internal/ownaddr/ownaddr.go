// Package ownaddr finds out every hour which public addresses the home has, and once a day or when they changed what the
// address gateway says about them and about the home's IPv6 network.
// For display only: nothing here opens an incident, notifies or blocks.
package ownaddr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trick77/homeguard/internal/addrinfo"
)

const (
	// lookEvery is how often the home's addresses are asked for: nobody tells when a provider changes them. The gateway
	// is asked only about what it has not rated lately.
	lookEvery = time.Hour
	rateEvery = 24 * time.Hour
	// maxChanges is how many changes within rateEvery the gateway hears of: behind a provider's address pool or two
	// uplinks every look may find another address, which would use up the month's quota.
	maxChanges  = 3
	callTimeout = 15 * time.Second
	maxAnswer   = 256 // bytes, an address and a line break

	// ratedWithin is between two looks: the one a day later asks again, however long the calls took, the one before not.
	ratedWithin = rateEvery - lookEvery/2
	// shownFor is how long a rating counts while no newer one is to be had.
	shownFor = 2 * rateEvery
)

// family is a version of IP and who tells the home's address in it. The next one is asked when the one before fails.
type family struct {
	name     string
	services []string
	is       func(netip.Addr) bool
}

var families = [...]family{
	{"IPv4", []string{"https://ipv4.o11.net", "https://ipv4.icanhazip.com"}, netip.Addr.Is4},
	{"IPv6", []string{"https://ipv6.o11.net", "https://ipv6.icanhazip.com"}, netip.Addr.Is6},
}

const ipv6 = 1 // in families

// Gateway rates addresses; addrinfo.Service is one.
type Gateway interface {
	State(ctx context.Context) (addrinfo.State, error)
	LookupWithin(ctx context.Context, addrs []string, maxAge time.Duration) ([]addrinfo.Info, addrinfo.State, error)
	NetworkWithin(ctx context.Context, p netip.Prefix, maxAge time.Duration) (*addrinfo.Network, addrinfo.State, error)
}

// Options configures a Checker.
type Options struct {
	HTTP    *http.Client
	Gateway Gateway
	// Networks are the public networks the owner says are the home's. The IPv6 one around the home's address is checked
	// as a whole, without one its /64.
	Networks []netip.Prefix
	Log      *slog.Logger
	Now      func() time.Time // nil for time.Now
}

// State is what is known about the home's addresses.
type State struct {
	KeySet    bool            // false: nothing is asked
	Addresses []addrinfo.Info // IPv4 first; without those whose rating is missing or too old
	// Network is the home's IPv6 network: every device has an address of its own there. nil: there is none, or it is not
	// checked, then NetworkFailing says so once a check ended.
	Network *addrinfo.Network
	Failing bool // a check ended and Addresses is not all there should be
	// NetworkFailing: a check ended without an answer about the network, that is too old, or the gateway answered
	// without looking into it.
	NetworkFailing bool
}

// own is the home's address in a family.
type own struct {
	addr    string
	foundAt time.Time
	rating  addrinfo.Info // without an address: none yet
}

// Checker knows the home's public addresses. Safe for concurrent use.
type Checker struct {
	opt  Options
	wake chan struct{}

	mu      sync.Mutex // guards what follows
	own     [len(families)]own
	network *addrinfo.Network // nil: none yet
	changes []time.Time       // within rateEvery, at most maxChanges
	checked bool
	blind   blindAnswer // the last one check returned an error for
}

// blindAnswer tells apart the gateway's answers without a look into the network.
type blindAnswer struct {
	prefix string
	at     time.Time
}

// New returns a Checker that asks nothing until Run.
func New(o Options) *Checker {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Checker{opt: o, wake: make(chan struct{}, 1)}
}

// Wake makes Run check now, for a gateway key that changed.
func (c *Checker) Wake() {
	select {
	case c.wake <- struct{}{}:
	default: // Run has yet to look
	}
}

// State returns what the last checks found.
func (c *Checker) State(ctx context.Context) (State, error) {
	gateway, err := c.opt.Gateway.State(ctx)
	if err != nil {
		return State{}, err
	}
	s := State{KeySet: gateway.KeySet}
	if !s.KeySet {
		return s, nil
	}
	oldest := c.opt.Now().Add(-shownFor)
	c.mu.Lock()
	defer c.mu.Unlock()
	for n, o := range c.own {
		switch {
		case !c.expected(n):
		case o.rating.Address != "" && !o.rating.CheckedAt.Before(oldest):
			s.Addresses = append(s.Addresses, o.rating)
		default:
			s.Failing = c.checked
		}
	}
	if c.expected(ipv6) {
		switch n := c.network; {
		case n == nil || n.CheckedAt.Before(oldest):
			s.NetworkFailing = c.checked
		case n.Looked: // a guard, checkNetwork lets no other through
			s.Network = n
		}
	}
	return s, nil
}

// networkOf is the home's network around its IPv6 address: the widest one the owner named, else the /64. Wider than a
// /48 is no home's, there the neighbours would show.
func (c *Checker) networkOf(addr string) (netip.Prefix, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.Prefix{}, err
	}
	bits := 64
	for _, p := range c.opt.Networks {
		if p.Contains(a) && p.Bits() >= 48 {
			bits = min(bits, p.Bits())
		}
	}
	return a.Prefix(bits)
}

// expected says whether the home should have an address in families[n]: IPv4 always, IPv6 when it had one lately. The
// caller holds mu.
func (c *Checker) expected(n int) bool {
	return n == 0 || c.own[n].addr != "" && !c.own[n].foundAt.Before(c.opt.Now().Add(-shownFor))
}

// Run checks at once, then every hour and after Wake, until ctx ends. Without a key it asks nobody.
func (c *Checker) Run(ctx context.Context) {
	for {
		if err := c.check(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			c.opt.Log.Warn("checking the home's public address failed", "err", err)
		}
		t := time.NewTimer(lookEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-c.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// check asks for the addresses and their ratings. A home that never had IPv6 is no error.
func (c *Checker) check(ctx context.Context) error {
	gateway, err := c.opt.Gateway.State(ctx)
	if err != nil || !gateway.KeySet {
		return err
	}
	var (
		found  [len(families)]string
		wanted []string
		errs   []error
	)
	for n, f := range families {
		addr, err := c.address(ctx, f)
		if err != nil {
			c.mu.Lock()
			if c.expected(n) {
				errs = append(errs, err)
			}
			c.mu.Unlock()
			continue
		}
		found[n] = addr
		wanted = append(wanted, addr)
	}
	if len(wanted) == 0 {
		c.keep(found, nil, nil)
		return errors.Join(errs...)
	}
	if !c.mayAsk(found) {
		return errors.Join(errs...) // what is known stays, for a day at most
	}
	infos, gateway, err := c.opt.Gateway.LookupWithin(ctx, wanted, ratedWithin)
	if err != nil {
		return err
	}
	var network *addrinfo.Network
	if found[ipv6] != "" {
		if network, err = c.checkNetwork(ctx, found[ipv6]); err != nil {
			errs = append(errs, err)
		}
	}
	c.keep(found, infos, network)
	oldest := c.opt.Now().Add(-ratedWithin)
	fresh := 0
	for _, i := range infos {
		if !i.CheckedAt.Before(oldest) {
			fresh++
		}
	}
	if fresh < len(wanted) {
		errs = append(errs, fmt.Errorf(
			"the gateway rated %d of %d addresses, its state is %s", fresh, len(wanted), gateway.Status))
	}
	return errors.Join(errs...)
}

// mayAsk says whether the gateway may be asked about found, and counts it when an address is another than before.
func (c *Checker) mayAsk(found [len(families)]string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := false
	for n, addr := range found {
		changed = changed || addr != "" && c.own[n].addr != "" && c.own[n].addr != addr
	}
	if !changed {
		return true
	}
	now := c.opt.Now()
	c.changes = slices.DeleteFunc(c.changes, func(at time.Time) bool { return now.Sub(at) >= rateEvery })
	if len(c.changes) >= maxChanges {
		return false
	}
	c.changes = append(c.changes, now)
	return true
}

// checkNetwork asks which addresses are listed in the home's IPv6 network, the one around addr. What it returns with an
// error is an older answer, nil for none. An answer without a look into the network is none either; it comes back from
// the gateway's store every hour until it is asked again, only the first time is an error.
func (c *Checker) checkNetwork(ctx context.Context, addr string) (*addrinfo.Network, error) {
	p, err := c.networkOf(addr)
	if err != nil {
		return nil, err
	}
	n, gateway, err := c.opt.Gateway.NetworkWithin(ctx, p, ratedWithin)
	if err != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.network != nil && c.network.Prefix == p.String() {
			return c.network, err
		}
		return nil, err
	}
	if n == nil || n.CheckedAt.Before(c.opt.Now().Add(-ratedWithin)) {
		if n != nil && !n.Looked {
			n = nil
		}
		return n, fmt.Errorf("the gateway did not check the IPv6 network, its state is %s", gateway.Status)
	}
	if n.Looked {
		return n, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.blind.prefix == n.Prefix && c.blind.at.Equal(n.CheckedAt) {
		return nil, nil
	}
	c.blind = blindAnswer{prefix: n.Prefix, at: n.CheckedAt}
	return nil, fmt.Errorf("the gateway answered without looking into the IPv6 network %s", n.Prefix)
}

// keep takes over infos and network. A family whose address was not found keeps what it had, until that is too old; one
// with another address than before does not: the rating is not about this home anymore.
func (c *Checker) keep(found [len(families)]string, infos []addrinfo.Info, network *addrinfo.Network) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checked = true
	if found[ipv6] != "" {
		c.network = network
	}
	for n, addr := range found {
		if addr == "" {
			continue
		}
		if c.own[n].addr != addr {
			c.own[n] = own{addr: addr}
		}
		c.own[n].foundAt = c.opt.Now()
		for _, i := range infos {
			if i.Address == addr {
				c.own[n].rating = i
			}
		}
	}
}

// address asks f's services, one after the other, for the home's address.
func (c *Checker) address(ctx context.Context, f family) (string, error) {
	var errs []error
	for _, service := range f.services {
		addr, err := c.ask(ctx, service)
		if err == nil && (!f.is(addr) || !addrinfo.Public(addr)) {
			err = fmt.Errorf("%s answered with no public %s address", service, f.name)
		}
		if err == nil {
			return addr.String(), nil
		}
		errs = append(errs, err)
	}
	return "", errors.Join(errs...)
}

func (c *Checker) ask(ctx context.Context, service string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, service, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	resp, err := c.opt.HTTP.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err // the service is named already
		}
		return netip.Addr{}, fmt.Errorf("%s cannot be reached: %w", service, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("%s answered with status %d", service, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("the answer of %s broke off: %w", service, err)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s answered with something else than an address", service)
	}
	return addr, nil
}

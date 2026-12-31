package ownaddr

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/homeguard/internal/addrinfo"
)

const (
	v4 = "203.0.113.24"
	v6 = "2001:db8:4a1:1::53"
)

// world is the services that tell an address and the gateway that rates it.
type world struct {
	mu      sync.Mutex
	answers map[string]string // by host; a missing one cannot be reached
	asked   []string          // hosts
	noKey   bool
	down    bool // the gateway
	feeds   int64
	rated   map[string]addrinfo.Info
	lookups int // that reached the gateway

	blind    bool // the gateway does not look into networks
	network  *addrinfo.Network
	networks []string // that reached the gateway

	networkErr error

	log strings.Builder // what the Checker logs
}

func newWorld() *world {
	return &world{
		answers: map[string]string{"ipv4.o11.net": v4, "ipv6.o11.net": v6 + "\n"}, rated: map[string]addrinfo.Info{},
	}
}

func (w *world) change(f func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f()
}

// Write takes what the Checker logs.
func (w *world) Write(line []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.log.Write(line)
}

func (w *world) RoundTrip(r *http.Request) (*http.Response, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, r.URL.Host)
	body, ok := w.answers[r.URL.Host]
	if !ok {
		return nil, errors.New("no route")
	}
	status := http.StatusOK
	if body == "503" {
		status = http.StatusServiceUnavailable
	}
	return &http.Response{
		StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r,
	}, nil
}

func (w *world) State(context.Context) (addrinfo.State, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return addrinfo.State{KeySet: !w.noKey, Status: addrinfo.StatusReady}, nil
}

// LookupWithin caches as addrinfo.Service does.
func (w *world) LookupWithin(
	_ context.Context, addrs []string, maxAge time.Duration,
) ([]addrinfo.Info, addrinfo.State, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	asked := false
	var out []addrinfo.Info
	for _, a := range addrs {
		i, ok := w.rated[a]
		if (!ok || time.Since(i.CheckedAt) > maxAge) && !w.down {
			i, ok, asked = addrinfo.Info{Address: a, CheckedAt: time.Now(), FeedCount: w.feeds}, true, true
			w.rated[a] = i
		}
		if ok {
			out = append(out, i)
		}
	}
	if asked {
		w.lookups++
	}
	return out, addrinfo.State{KeySet: true, Status: addrinfo.StatusReady}, nil
}

// NetworkWithin keeps the last network as addrinfo.Service does.
func (w *world) NetworkWithin(
	_ context.Context, p netip.Prefix, maxAge time.Duration,
) (*addrinfo.Network, addrinfo.State, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.networkErr != nil {
		return nil, addrinfo.State{}, w.networkErr
	}
	if w.network != nil && w.network.Prefix != p.String() {
		w.network = nil
	}
	if (w.network == nil || time.Since(w.network.CheckedAt) > maxAge) && !w.down {
		w.network = &addrinfo.Network{Prefix: p.String(), CheckedAt: time.Now(), Looked: !w.blind}
		w.networks = append(w.networks, p.String())
	}
	return w.network, addrinfo.State{KeySet: true, Status: addrinfo.StatusReady}, nil
}

func running(t *testing.T, w *world, f func(t *testing.T, c *Checker), networks ...string) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		o := Options{HTTP: &http.Client{Transport: w}, Gateway: w, Log: slog.New(slog.NewTextHandler(w, nil))}
		for _, n := range networks {
			o.Networks = append(o.Networks, netip.MustParsePrefix(n))
		}
		c := New(o)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); c.Run(ctx) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		f(t, c)
	})
}

// want checks the addresses shown.
func want(t *testing.T, c *Checker, when string, failing bool, addrs ...string) State {
	t.Helper()
	synctest.Wait()
	s, err := c.State(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, i := range s.Addresses {
		got = append(got, i.Address)
	}
	if !slices.Equal(got, addrs) || s.Failing != failing {
		t.Errorf("%s: %v, failing %v, want %v, %v", when, got, s.Failing, addrs, failing)
	}
	return s
}

func TestOnceADay(t *testing.T) {
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		want(t, c, "at the start", false, v4, v6)
		time.Sleep(rateEvery - time.Second)
		synctest.Wait()
		if w.lookups != 1 {
			t.Errorf("%d lookups before a day, want 1", w.lookups)
		}
		w.change(func() { w.feeds = 4 })
		time.Sleep(time.Second)
		s := want(t, c, "after a day", false, v4, v6)
		if w.lookups != 2 || s.Addresses[0].FeedCount != 4 || !s.Addresses[0].CheckedAt.Equal(time.Now()) {
			t.Errorf("after a day: %d lookups, %+v", w.lookups, s.Addresses)
		}
		if want := slices.Repeat([]string{"ipv4.o11.net", "ipv6.o11.net"}, 25); !slices.Equal(w.asked, want) {
			t.Errorf("asked %v, want both every hour", w.asked)
		}
	})
}

// The gateway is asked at once about what is new, and about nothing else.
func TestAddressChanges(t *testing.T) {
	const newV4, newV6, moved = "198.51.100.9", "2001:db8:4a1:1::77", "2001:db8:7::1"
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		start := time.Now()
		for _, step := range []struct {
			name, v4, v6      string
			lookups, networks int
		}{
			{"nothing", v4, v6, 1, 1},
			{"IPv4", newV4, v6, 2, 1},
			{"IPv6 in the same network", newV4, newV6, 3, 1},
			{"the network", newV4, moved, 4, 2},
			{"nothing again", newV4, moved, 4, 2},
		} {
			w.change(func() { w.answers = map[string]string{"ipv4.o11.net": step.v4, "ipv6.o11.net": step.v6} })
			time.Sleep(lookEvery)
			s := want(t, c, step.name, false, step.v4, step.v6)
			if w.lookups != step.lookups || len(w.networks) != step.networks {
				t.Errorf("%s: %d lookups, networks %v, want %d and %d",
					step.name, w.lookups, w.networks, step.lookups, step.networks)
			}
			if p := netip.MustParsePrefix(s.Network.Prefix); !p.Contains(netip.MustParseAddr(step.v6)) {
				t.Errorf("%s: network %s", step.name, p)
			}
		}
		if at := w.rated[v6].CheckedAt; !at.Equal(start) {
			t.Errorf("the first address was rated again at %v", at)
		}
	})
}

// Other addresses at every look: the quota must last, and what is shown must neither vanish nor get too old.
func TestAddressChangesAllTheTime(t *testing.T) {
	const days = 5
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		for i := range days * 24 {
			w.change(func() {
				w.answers = map[string]string{
					"ipv4.o11.net": netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String(),
					"ipv6.o11.net": []string{"2001:db8:a::1", "2001:db8:b::1"}[i%2],
				}
			})
			time.Sleep(lookEvery)
			synctest.Wait()
			s, err := c.State(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(s.Addresses) != 2 || s.Network == nil || s.Failing || s.NetworkFailing {
				t.Fatalf("after %d hours: %+v", i+1, s)
			}
		}
		if w.lookups != 1+days*maxChanges {
			t.Errorf("%d lookups in %d days, want %d", w.lookups, days, 1+days*maxChanges)
		}
		if len(w.networks) > w.lookups {
			t.Errorf("%d lookups of networks", len(w.networks))
		}
	})
}

func TestSecondService(t *testing.T) {
	for name, answer := range map[string]string{
		"status": "503", "a page": "<html>", "another family": v6, "private": "192.168.1.1", "nothing": "",
	} {
		w := newWorld()
		w.answers = map[string]string{"ipv4.o11.net": answer, "ipv4.icanhazip.com": v4 + "\n"}
		running(t, w, func(t *testing.T, c *Checker) {
			want(t, c, name, false, v4)
			time.Sleep(lookEvery - time.Second)
			synctest.Wait()
			if len(w.asked) != 4 {
				t.Errorf("%s: asked %v", name, w.asked)
			}
		})
	}
}

func TestNoKey_asksNobody(t *testing.T) {
	w := newWorld()
	w.noKey = true
	running(t, w, func(t *testing.T, c *Checker) {
		time.Sleep(3 * rateEvery)
		if s := want(t, c, "without a key", false); s.KeySet || len(w.asked) != 0 {
			t.Errorf("without a key: %+v, asked %v", s, w.asked)
		}
		w.change(func() { w.noKey = false })
		want(t, c, "before the check", false)
		c.Wake()
		want(t, c, "with a key", false, v4, v6)
		w.change(func() { w.noKey = true })
		want(t, c, "key removed", false)
	})
}

func TestAddressServicesFail(t *testing.T) {
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		w.change(func() { w.answers = nil })
		time.Sleep(rateEvery)
		want(t, c, "a day old", false, v4, v6)
		time.Sleep(rateEvery + time.Second)
		want(t, c, "too old", true)
		w.change(func() { w.answers = map[string]string{"ipv4.o11.net": v4} })
		time.Sleep(lookEvery)
		want(t, c, "back within the hour", false, v4)
	})
}

// One address must not look like all of them.
func TestIPv4Missing(t *testing.T) {
	w := newWorld()
	w.answers = map[string]string{"ipv6.o11.net": v6}
	running(t, w, func(t *testing.T, c *Checker) {
		want(t, c, "at the start", true, v6)
		w.change(func() { w.answers["ipv4.o11.net"] = v4 })
		time.Sleep(lookEvery)
		want(t, c, "back within the hour", false, v4, v6)
	})
}

func TestIPv6Gone(t *testing.T) {
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		w.change(func() { delete(w.answers, "ipv6.o11.net") })
		time.Sleep(rateEvery)
		want(t, c, "a day old", false, v4, v6)
		time.Sleep(rateEvery + time.Second)
		want(t, c, "the home has none anymore", false, v4)
	})
}

func TestNetwork_whichOne(t *testing.T) {
	for name, c := range map[string]struct {
		networks []string
		want     string
	}{
		"none named":       {nil, "2001:db8:4a1:1::/64"},
		"the owner's":      {[]string{"203.0.113.0/24", "2001:db8:4a1::/56"}, "2001:db8:4a1::/56"},
		"the widest":       {[]string{"2001:db8:4a1:1::/64", "2001:db8:4a1::/48", "2001:db8:4a1::/56"}, "2001:db8:4a1::/48"},
		"another home's":   {[]string{"2001:db8:999::/56"}, "2001:db8:4a1:1::/64"},
		"the provider's":   {[]string{"2001:db8::/32"}, "2001:db8:4a1:1::/64"},
		"a single address": {[]string{v6 + "/128"}, "2001:db8:4a1:1::/64"},
	} {
		w := newWorld()
		running(t, w, func(t *testing.T, ch *Checker) {
			if s := want(t, ch, name, false, v4, v6); s.Network == nil || s.Network.Prefix != c.want {
				t.Errorf("%s: %+v, want %s", name, s.Network, c.want)
			}
		}, c.networks...)
	}
}

func TestNetwork_onceADay(t *testing.T) {
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		want(t, c, "at the start", false, v4, v6)
		time.Sleep(rateEvery)
		if s := want(t, c, "after a day", false, v4, v6); len(w.networks) != 2 || !s.Network.CheckedAt.Equal(time.Now()) {
			t.Errorf("after a day: asked %v, %+v", w.networks, s.Network)
		}
		w.change(func() { delete(w.answers, "ipv6.o11.net") })
		time.Sleep(rateEvery)
		if s := want(t, c, "IPv6 not found", false, v4, v6); s.Network == nil {
			t.Error("the network is gone at once")
		}
		time.Sleep(rateEvery + time.Second)
		if s := want(t, c, "the home has none anymore", false, v4); s.Network != nil {
			t.Errorf("still there: %+v", s.Network)
		}
	})
}

// An answer without a look is none, but it is neither asked for nor logged again every hour.
func TestNetwork_gatewayDoesNotLook(t *testing.T) {
	w := newWorld()
	w.blind = true
	running(t, w, func(t *testing.T, c *Checker) {
		blind := func(when string, answers int) {
			t.Helper()
			s := want(t, c, when, false, v4, v6)
			if s.Network != nil || !s.NetworkFailing || len(w.networks) != answers {
				t.Errorf("%s: %+v, failing %v, asked %v", when, s.Network, s.NetworkFailing, w.networks)
			}
			const warning = "answered without looking into the IPv6 network 2001:db8:4a1:1::/64"
			var got string
			w.change(func() { got = w.log.String() })
			if strings.Count(got, warning) != answers || strings.Count(got, "\n") != answers {
				t.Errorf("%s: logged %q, want %d warnings", when, got, answers)
			}
		}
		blind("at the start", 1)
		time.Sleep(lookEvery)
		blind("an hour later", 1)
		time.Sleep(rateEvery - lookEvery - time.Second)
		blind("before a day", 1)
		w.change(func() {
			if len(w.asked) != 2*24 {
				t.Errorf("asked %v, want both every hour", w.asked)
			}
		})
		time.Sleep(time.Second)
		blind("the next answer", 2)

		// Without a newer answer the old one stays none.
		w.change(func() { w.down = true })
		time.Sleep(rateEvery)
		if s := want(t, c, "gateway down", false, v4, v6); s.Network != nil || !s.NetworkFailing {
			t.Errorf("gateway down: %+v, failing %v", s.Network, s.NetworkFailing)
		}
		w.change(func() { w.down, w.blind = false, false })
		time.Sleep(lookEvery)
		if s := want(t, c, "it looks", false, v4, v6); s.Network == nil || s.NetworkFailing {
			t.Errorf("it looks: %+v, failing %v", s.Network, s.NetworkFailing)
		}
	})
}

// A failing database takes neither the last answer about the network nor the ratings of the addresses away.
func TestNetwork_lookupFails(t *testing.T) {
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		w.change(func() { w.networkErr = errors.New("database is locked") })
		time.Sleep(rateEvery)
		if s := want(t, c, "a day old", false, v4, v6); s.Network == nil || s.NetworkFailing {
			t.Errorf("a day old: %+v, failing %v", s.Network, s.NetworkFailing)
		}
		time.Sleep(rateEvery + time.Second)
		if s := want(t, c, "too old", false, v4, v6); s.Network != nil || !s.NetworkFailing {
			t.Errorf("too old: %+v, failing %v", s.Network, s.NetworkFailing)
		}
		w.change(func() { w.networkErr = nil })
		time.Sleep(lookEvery)
		if s := want(t, c, "back within the hour", false, v4, v6); s.Network == nil || s.NetworkFailing {
			t.Errorf("back: %+v, failing %v", s.Network, s.NetworkFailing)
		}
	})
}

func TestNetwork_newPrefixNotChecked(t *testing.T) {
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		w.change(func() {
			w.down = true
			w.answers["ipv6.o11.net"] = "2001:db8:7::1"
		})
		time.Sleep(rateEvery)
		if s := want(t, c, "moved", true, v4); s.Network != nil || !s.NetworkFailing {
			t.Errorf("the old network: %+v, failing %v", s.Network, s.NetworkFailing)
		}
		w.change(func() { w.down = false })
		time.Sleep(lookEvery)
		if s := want(t, c, "back", false, v4, "2001:db8:7::1"); s.Network == nil || s.Network.Prefix != "2001:db8:7::/64" {
			t.Errorf("back: %+v", s.Network)
		}
	})
}

func TestGatewayFails(t *testing.T) {
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		w.change(func() {
			w.down = true
			w.answers["ipv4.o11.net"] = "198.51.100.9"
		})
		time.Sleep(rateEvery)
		// What is known is about an address that is somebody else's now.
		want(t, c, "new address, not rated", true, v6)
		time.Sleep(rateEvery + time.Second)
		want(t, c, "too old", true)
		w.change(func() { w.down = false })
		time.Sleep(lookEvery)
		want(t, c, "back within the hour", false, "198.51.100.9", v6)
	})
}

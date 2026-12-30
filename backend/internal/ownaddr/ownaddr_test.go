package ownaddr

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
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

func running(t *testing.T, w *world, f func(t *testing.T, c *Checker)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		c := New(Options{HTTP: &http.Client{Transport: w}, Gateway: w, Log: slog.New(slog.DiscardHandler)})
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
		time.Sleep(checkEvery - time.Second)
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
		if !slices.Equal(w.asked, []string{"ipv4.o11.net", "ipv6.o11.net", "ipv4.o11.net", "ipv6.o11.net"}) {
			t.Errorf("asked %v", w.asked)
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
			// No IPv6 at home is nothing to try again for.
			time.Sleep(checkEvery - time.Second)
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
		time.Sleep(3 * checkEvery)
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
		time.Sleep(checkEvery)
		want(t, c, "a day old", false, v4, v6)
		time.Sleep(checkEvery + time.Second)
		want(t, c, "too old", true)
		w.change(func() { w.answers = map[string]string{"ipv4.o11.net": v4} })
		time.Sleep(retryAfter)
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
		time.Sleep(retryAfter)
		want(t, c, "back within the hour", false, v4, v6)
	})
}

func TestIPv6Gone(t *testing.T) {
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		w.change(func() { delete(w.answers, "ipv6.o11.net") })
		time.Sleep(checkEvery)
		want(t, c, "a day old", false, v4, v6)
		time.Sleep(checkEvery + time.Second)
		want(t, c, "the home has none anymore", false, v4)
	})
}

func TestGatewayFails(t *testing.T) {
	w := newWorld()
	running(t, w, func(t *testing.T, c *Checker) {
		w.change(func() {
			w.down = true
			w.answers["ipv4.o11.net"] = "198.51.100.9"
		})
		time.Sleep(checkEvery)
		// What is known is about an address that is somebody else's now.
		want(t, c, "new address, not rated", true, v6)
		time.Sleep(checkEvery + time.Second)
		want(t, c, "too old", true)
		w.change(func() { w.down = false })
		time.Sleep(retryAfter)
		want(t, c, "back within the hour", false, "198.51.100.9", v6)
	})
}

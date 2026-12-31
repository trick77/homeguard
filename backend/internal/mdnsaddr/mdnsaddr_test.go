package mdnsaddr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/neigh"
)

const (
	macA = "02:00:00:00:00:0a"
	macB = "02:00:00:00:00:0b"
)

var (
	linkA = netip.MustParseAddr("fe80::a")
	linkB = netip.MustParseAddr("fe80::b")
	addr1 = netip.MustParseAddr("fd00:1::1")
	addr2 = netip.MustParseAddr("fd00:1::2")
)

// responder is a device: it answers PTR for its service with its hosts, and AAAA with their addresses.
type responder struct {
	service string
	hosts   map[string][]string
}

// home is a link with devices on it. What they answer waits for the next listen.
type home struct {
	t       *testing.T
	devices map[netip.Addr]responder
	pending []func(func(netip.Addr, *dns.Msg))
	closed  bool
	failing bool
	unicast map[netip.Addr]bool // who was asked directly, too
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (h *home) ask(name string, qtype uint16, to netip.Addr) error {
	if h.failing {
		return errors.New("no route")
	}
	if to.IsValid() {
		h.unicast[to] = true
	}
	for from, d := range h.devices {
		m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}}
		switch {
		case name == browse:
			m.Answer = append(m.Answer, rr(h.t, browse+" 10 IN PTR "+d.service))
		case name == d.service:
			for host := range d.hosts {
				m.Answer = append(m.Answer, rr(h.t, d.service+" 10 IN PTR x."+d.service))
				m.Extra = append(m.Extra, rr(h.t, "x."+d.service+" 10 IN SRV 0 0 1 "+host))
			}
		case qtype == dns.TypeAAAA:
			for _, ip := range d.hosts[name] {
				m.Answer = append(m.Answer, rr(h.t, name+" 10 IN AAAA "+ip))
			}
		}
		if len(m.Answer) > 0 {
			h.pending = append(h.pending, func(heard func(netip.Addr, *dns.Msg)) { heard(from, m) })
		}
	}
	return nil
}

func (h *home) listen(_ context.Context, _ time.Duration, heard func(netip.Addr, *dns.Msg)) {
	for _, answer := range h.pending {
		answer(heard)
	}
	h.pending = nil
}

func (h *home) close() { h.closed = true }

func newFinder(t *testing.T, h *home, neighbours ...neigh.Neighbour) (*Finder, *map[netip.Addr]string) {
	h.t, h.unicast = t, map[netip.Addr]bool{}
	var found map[netip.Addr]string
	f := New(Options{
		Interfaces: func(context.Context) ([]int, error) { return []int{1}, nil },
		Neighbours: func() ([]neigh.Neighbour, error) { return neighbours, nil },
		Found:      func(_ context.Context, macs map[netip.Addr]string) error { found = macs; return nil },
		Log:        slog.New(slog.DiscardHandler),
	})
	f.open = func(int) (link, error) { return h, nil }
	return f, &found
}

func TestRound(t *testing.T) {
	at := func(ip netip.Addr, mac string, index int) neigh.Neighbour {
		return neigh.Neighbour{IP: ip, MAC: mac, Interface: index}
	}
	both := []neigh.Neighbour{at(linkA, macA, 1), at(linkB, macB, 1)}
	tv := responder{castService, map[string][]string{
		"tv.local.": {"fe80::a", "fd00:1::1", "::1", "ff02::1"}, "cast.local.": {"fd00:1::2"},
	}}
	for _, tc := range []struct {
		name          string
		devices       map[netip.Addr]responder
		neighbours    []neigh.Neighbour
		first, second map[netip.Addr]string
	}{
		{
			"a second name only when told twice", map[netip.Addr]responder{linkA: tv}, both,
			map[netip.Addr]string{addr1: macA}, map[netip.Addr]string{addr1: macA, addr2: macA},
		},
		{
			"never one that answers for the sleeping", map[netip.Addr]responder{linkA: {sleepProxy, map[string][]string{
				"box.local.": {"fe80::a", "fd00:1::1"}, "asleep.local.": {"fe80::c", "fd00:1::2"},
			}}}, both,
			map[netip.Addr]string{addr1: macA}, map[netip.Addr]string{addr1: macA},
		},
		{
			"only names of others", map[netip.Addr]responder{linkA: {"_x._tcp.local.", map[string][]string{
				"x.local.": {"fd00:1::1"},
			}}}, both, nil, nil,
		},
		{
			"claimed by two", map[netip.Addr]responder{
				linkA: {"_x._tcp.local.", map[string][]string{"a.local.": {"fe80::a", "fd00:1::1"}}},
				linkB: {"_x._tcp.local.", map[string][]string{"b.local.": {"fe80::b", "fd00:1::1", "fd00:1::2"}}},
			}, both,
			map[netip.Addr]string{addr1: "", addr2: macB}, map[netip.Addr]string{addr1: "", addr2: macB},
		},
		{
			"a second name claimed by two", map[netip.Addr]responder{
				linkA: tv,
				linkB: {castService, map[string][]string{"b.local.": {"fe80::b"}, "cast.local.": {"fd00:1::2"}}},
			}, both,
			map[netip.Addr]string{addr1: macA, addr2: ""}, map[netip.Addr]string{addr1: macA, addr2: ""},
		},
		{
			"a hub's sensors", map[netip.Addr]responder{linkA: {"_matter._tcp.local.", map[string][]string{
				"hub.local.": {"fe80::a", "fd00:1::1"}, "sensor.local.": {"fd00:1::2"},
			}}}, both,
			map[netip.Addr]string{addr1: macA}, map[netip.Addr]string{addr1: macA},
		},
		{"MAC on another interface", map[netip.Addr]responder{linkA: tv}, []neigh.Neighbour{at(linkA, macA, 2)}, nil, nil},
		{"MAC not known", map[netip.Addr]responder{linkA: tv}, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &home{devices: tc.devices}
			f, found := newFinder(t, h, tc.neighbours...)
			for i, want := range []map[netip.Addr]string{tc.first, tc.second} {
				*found = nil
				if err := f.round(t.Context()); err != nil {
					t.Fatal(err)
				}
				if *found == nil {
					t.Fatal("not told of the round")
				}
				if !maps.Equal(*found, want) {
					t.Errorf("round %d: %v, want %v", i+1, *found, want)
				}
			}
			if !h.closed {
				t.Error("left open")
			}
			for ip := range tc.devices {
				if !h.unicast[ip] {
					t.Errorf("%s was not asked itself: the host does not look up its MAC", ip)
				}
			}
		})
	}
}

// The packet that says a device answers for the sleeping may get lost, in two rounds in a row even.
func TestRound_remembersTheProxy(t *testing.T) {
	hosts := map[string][]string{"box.local.": {"fe80::a"}, "asleep.local.": {"fd00:1::2"}}
	h := &home{devices: map[netip.Addr]responder{linkA: {sleepProxy, hosts}}}
	f, found := newFinder(t, h, neigh.Neighbour{IP: linkA, MAC: macA, Interface: 1})
	for i := range 3 {
		if err := f.round(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(*found) != 0 {
			t.Errorf("round %d: %v", i+1, *found)
		}
		h.devices[linkA] = responder{"_x._tcp.local.", hosts}
	}
}

// What a device takes back, asks itself or tells of a name it offers nothing under does not count.
func TestAnswers_ignored(t *testing.T) {
	a := &answers{peers: map[netip.Addr]*peer{}, types: map[string]bool{}}
	msg := func(response bool, records ...string) *dns.Msg {
		m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: response}}
		for _, s := range records {
			m.Answer = append(m.Answer, rr(t, s))
		}
		return m
	}
	a.add(linkA, msg(false, "x._x._tcp.local. 10 IN SRV 0 0 1 a.local."))
	if len(a.peers) != 0 {
		t.Error("a question counts as an answer")
	}
	a.add(linkA, msg(true, "x._x._tcp.local. 0 IN SRV 0 0 1 gone.local.", "x._x._tcp.local. 10 IN SRV 0 0 1 a.example.",
		"y._x._tcp.local. 10 IN SRV 0 0 1 a.local.", "a.local. 0 IN AAAA fd00:1::1", "b.local. 10 IN AAAA fd00:1::2"))
	hosts := a.peers[linkA].hosts
	if addrs, ok := hosts["a.local."]; len(hosts) != 1 || !ok || len(addrs) != 0 {
		t.Errorf("hosts = %v, want a.local. without an address", hosts)
	}
}

// A hub tells of more devices than are kept: its own name counts all the same.
func TestAnswers_ownNameBeyondTheLimit(t *testing.T) {
	a := &answers{peers: map[netip.Addr]*peer{}, types: map[string]bool{}}
	m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}}
	for i := range maxHosts {
		m.Answer = append(m.Answer, rr(t, fmt.Sprintf("s%d._x._tcp.local. 10 IN SRV 0 0 1 s%d.local.", i, i)))
	}
	a.add(linkA, m)
	a.add(linkA, &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}, Answer: []dns.RR{
		rr(t, "hub.local. 10 IN AAAA fd00:1::1"), rr(t, "hub.local. 10 IN AAAA fe80::a"),
	}})
	if got := a.peers[linkA].hosts["hub.local."]; !slices.Contains(got, addr1) || !slices.Contains(got, linkA) {
		t.Errorf("its own addresses = %v", got)
	}
}

func TestRound_fails(t *testing.T) {
	h := &home{failing: true}
	f, found := newFinder(t, h)
	if err := f.round(t.Context()); err == nil {
		t.Error("no error")
	}
	if *found != nil {
		t.Error("told of a round nobody was asked in")
	}
	if !h.closed {
		t.Error("left open")
	}
}

// What fails around the asking is reported, and nobody is told of half a round.
func TestRound_failsAround(t *testing.T) {
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		change func(*Finder)
		told   bool
	}{
		"interfaces": {func(f *Finder) {
			f.opt.Interfaces = func(context.Context) ([]int, error) { return nil, broken }
		}, false},
		"interface gone": {func(f *Finder) { f.open = func(int) (link, error) { return nil, broken } }, false},
		"neighbour table": {func(f *Finder) {
			f.opt.Neighbours = func() ([]neigh.Neighbour, error) { return nil, broken }
		}, false},
		"one of two interfaces": {func(f *Finder) {
			open := f.open
			f.opt.Interfaces = func(context.Context) ([]int, error) { return []int{1, 2}, nil }
			f.open = func(index int) (link, error) {
				if index == 2 {
					return nil, broken
				}
				return open(index)
			}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			f, found := newFinder(t, &home{})
			tc.change(f)
			if err := f.round(t.Context()); !errors.Is(err, broken) {
				t.Errorf("error = %v, want %v", err, broken)
			}
			if told := *found != nil; told != tc.told {
				t.Errorf("told = %v, want %v", told, tc.told)
			}
		})
	}
	f, _ := newFinder(t, &home{})
	f.opt.Found = func(context.Context, map[netip.Addr]string) error { return broken }
	if err := f.round(t.Context()); !errors.Is(err, broken) {
		t.Errorf("error = %v, want that of who was told", err)
	}
}

// A network without IPv6 fails every round: one line, not one every 5 minutes.
func TestRun_logsAFailureOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, _ := newFinder(t, &home{failing: true})
		var log bytes.Buffer
		f.opt.Log = slog.New(slog.NewTextHandler(&log, nil))
		var rounds atomic.Int64
		interfaces := f.opt.Interfaces
		f.opt.Interfaces = func(ctx context.Context) ([]int, error) { rounds.Add(1); return interfaces(ctx) }
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); f.Run(ctx) }()
		time.Sleep(3 * lookEvery)
		cancel()
		<-done
		if got := strings.Count(log.String(), "\n"); rounds.Load() < 3 || got != 1 {
			t.Errorf("%d lines after %d rounds, want one:\n%s", got, rounds.Load(), &log)
		}
	})
}

func TestRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, _ := newFinder(t, &home{})
		var rounds atomic.Int64
		f.opt.Found = func(context.Context, map[netip.Addr]string) error { rounds.Add(1); return nil }
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); f.Run(ctx) }()
		after := func(d time.Duration, want int64) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			if got := rounds.Load(); got != want {
				t.Errorf("%d rounds, want %d", got, want)
			}
		}
		after(time.Second, 1)
		f.Wake()
		f.Wake() // one round for both
		after(wakeAfter-2*time.Second, 1)
		after(2*time.Second, 2)
		after(lookEvery-2*time.Second, 2)
		after(3*time.Second, 3)
		cancel()
		<-done
	})
}

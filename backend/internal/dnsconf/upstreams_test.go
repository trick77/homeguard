package dnsconf

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/dnsproxy"
)

const (
	plain  = "192.0.2.1:53"
	keyed  = "https://192.0.2.2/SECRET/dns-query"
	overTL = "tls://192.0.2.3:853"
)

// stored are the addresses in the database, in their order.
func (f *fixture) stored() []string {
	f.t.Helper()
	us, err := f.Upstreams(f.t.Context())
	f.ok(err)
	var out []string
	for _, u := range us {
		out = append(out, u.Address())
	}
	return out
}

// both wants the same upstreams stored and handed on.
func (f *fixture) both(want ...string) {
	f.t.Helper()
	same(f.t, f.stored(), want)
	same(f.t, f.ups, want)
}

func TestUpstreams_seededOnce(t *testing.T) {
	first := on(t, newFixture(t).db, "192.0.2.1", keyed, plain) // the first one twice
	first.ok(first.Start(t.Context()))
	first.both(plain, keyed)
	same(t, len(first.probed), 0) // it has to start without the internet

	for _, env := range [][]string{{"192.0.2.9"}, {}} {
		again := on(t, first.db, env...)
		again.ok(again.Start(t.Context()))
		again.both(plain, keyed)
	}
}

func TestUpstreams_noneAtTheFirstStart(t *testing.T) {
	f := on(t, newFixture(t).db, []string{}...)
	if err := f.Start(t.Context()); err == nil || !strings.Contains(err.Error(), "BACKEND_UPSTREAMS is required") {
		t.Errorf("start = %v", err)
	}
	same(t, len(f.settings), 0)
}

func TestUpstreams_change(t *testing.T) {
	f := newFixture(t)
	f.ok(f.Start(t.Context()))
	a, err := f.AddUpstream(t.Context(), " "+keyed+" ")
	f.ok(err)
	if a.ID != 2 || a.String() != "https://192.0.2.2" || fmt.Sprintf("%v %+v", a, a) != "https://192.0.2.2 https://192.0.2.2" {
		t.Errorf("added = %d %v", a.ID, a)
	}
	b, err := f.AddUpstream(t.Context(), "tls://192.0.2.3")
	f.ok(err)
	f.both(plain, keyed, overTL)
	same(t, f.probed, []string{keyed, overTL})

	f.ok(f.OrderUpstreams(t.Context(), []int64{b.ID, 1, a.ID}))
	f.both(overTL, plain, keyed)
	for _, ids := range [][]int64{nil, {1, 2}, {1, 2, 2}, {1, 2, 3, 3}, {1, 2, 4}} {
		if err := f.OrderUpstreams(t.Context(), ids); !errors.Is(err, ErrInvalid) {
			t.Errorf("order %v = %v", ids, err)
		}
	}
	f.both(overTL, plain, keyed)

	f.ok(f.RemoveUpstream(t.Context(), 1))
	f.both(overTL, keyed)
	if err := f.RemoveUpstream(t.Context(), 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
	_, err = f.AddUpstream(t.Context(), plain)
	f.ok(err)
	f.both(overTL, keyed, plain) // last, also after a gap

	again := on(t, f.db)
	again.ok(again.Start(t.Context()))
	again.both(overTL, keyed, plain)
}

func TestRemoveUpstream_notTheLastOne(t *testing.T) {
	f := newFixture(t)
	f.ok(f.Start(t.Context()))
	if err := f.RemoveUpstream(t.Context(), 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("the last one: %v", err)
	}
	if err := f.RemoveUpstream(t.Context(), 7); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown one: %v", err)
	}
	f.both(plain)
}

func TestAddUpstream_refused(t *testing.T) {
	f := newFixture(t)
	f.ok(f.Start(t.Context()))
	refused := func(address string, want error) {
		t.Helper()
		_, err := f.AddUpstream(t.Context(), address)
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", address, err, want)
		}
		if err != nil && address != "" && strings.Contains(err.Error(), address) {
			t.Errorf("the error quotes the address: %v", err)
		}
	}
	refused("", ErrInvalid)
	refused("https://dns.example/SECRET", ErrInvalid)
	refused("192.0.2.1", ErrExists) // the same with its port
	same(t, len(f.probed), 0)

	const silent = dnsproxy.CheckError("The upstream did not answer.")
	f.probeErr = silent
	if _, err := f.AddUpstream(t.Context(), keyed); err != silent { //nolint:errorlint // as it is: the address was valid
		t.Errorf("no answer = %v", err)
	}
	same(t, f.probed, []string{keyed})
	f.both(plain)

	f.probeErr = nil
	for i := range maxUpstreams - 1 {
		_, err := f.AddUpstream(t.Context(), fmt.Sprintf("192.0.2.%d", 10+i))
		f.ok(err)
	}
	refused(keyed, ErrInvalid)
	same(t, len(f.stored()), maxUpstreams)
}

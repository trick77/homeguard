package addrinfo

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"
)

var home = netip.MustParsePrefix("2001:db8:1:200::/56")

func (r *rig) network(status string, p netip.Prefix, maxAge time.Duration) *Network {
	r.t.Helper()
	n, st, err := r.NetworkWithin(r.t.Context(), p, maxAge)
	r.ok(err)
	if st.Status != status {
		r.t.Errorf("status = %+v, want %s", st, status)
	}
	return n
}

func TestNetwork(t *testing.T) {
	r := newRig(t)
	r.gw.set(reply(200, `{"results":[{"asn":64500,"as":null,"matches":[{"query":"2001:db8:1:200::/56",
		"matched_prefix":"2001:db8::/32","threat":{"level":"unknown","feed_count":0},"listed_address_count":60,
		"listed_addresses":[{"address":"2001:db8:1:203::4f2a","level":"malicious","feed_count":2},
			{"address":"2001:db8:1:204::1","level":"new"},{"address":"2001:db8:99::1","level":"malicious"},
			{"address":"nonsense"}]}]}],"unmatched":[],"invalid":[]}`))
	want := &Network{
		Prefix: "2001:db8:1:200::/56", CheckedAt: t0, Looked: true, Count: 60, Listed: []ListedAddress{
			{"2001:db8:1:203::4f2a", ThreatMalicious, 2}, {"2001:db8:1:204::1", ThreatSuspicious, 1},
		},
	}
	inside := netip.MustParsePrefix("2001:db8:1:2ff::1/56")
	if got := r.network(StatusReady, inside, day); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if calls := r.gw.asked(); len(calls) != 1 || calls[0].auth != "Bearer "+apiKey ||
		!slices.Equal(calls[0].queries, []string{"2001:db8:1:200::/56"}) {
		t.Fatalf("calls = %v", calls)
	}

	// From the database, also after a restart.
	again, err := New(r.opt)
	r.ok(err)
	got, _, err := again.NetworkWithin(t.Context(), home, day)
	r.ok(err)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("after a restart %+v\nwant %+v", got, want)
	}
	r.wantCalls(1)

	// A failing gateway leaves the old answer, but not to another network.
	r.gw.set(reply(500, `{}`))
	r.now = t0.Add(day + time.Minute)
	if got := r.network(StatusFailing, home, day); !reflect.DeepEqual(got, want) {
		t.Errorf("gateway fails: %+v", got)
	}
	r.wantCalls(2)
	if got := r.network(StatusFailing, netip.MustParsePrefix("2001:db8:2::/56"), day); got != nil {
		t.Errorf("another network: %+v", got)
	}
}

// An answer without the field is not one with an empty list.
func TestNetwork_lookedOrNot(t *testing.T) {
	for field, looked := range map[string]bool{``: false, `,"listed_addresses":[],"listed_address_count":0`: true} {
		for _, body := range []string{
			`{"results":[{"asn":1,"as":null,"matches":[{"query":"2001:db8:1:200::/56"` + field + `}]}]}`,
			`{"results":[],"unmatched":[{"query":"2001:db8:1:200::/56"` + field + `}]}`,
		} {
			r := newRig(t)
			r.gw.set(reply(200, body))
			if got := r.network(StatusReady, home, day); got == nil || got.Looked != looked || got.Count != 0 || len(got.Listed) != 0 {
				t.Errorf("%s: %+v", body, got)
			}
			r.network(StatusReady, home, day)
			r.wantCalls(1)
		}
	}
}

// A gateway that learns to look is not waited for a whole day.
func TestNetwork_askedAgainSoonerWhenItDidNotLook(t *testing.T) {
	const answer = `{"results":[],"unmatched":[{"query":"2001:db8:1:200::/56"%s}]}`
	r := newRig(t)
	r.gw.set(reply(200, fmt.Sprintf(answer, "")))
	r.network(StatusReady, home, day)
	r.gw.set(reply(200, fmt.Sprintf(answer, `,"listed_addresses":[]`)))
	r.now = t0.Add(blindFor)
	if got := r.network(StatusReady, home, day); got == nil || got.Looked {
		t.Errorf("asked again too soon: %+v", got)
	}
	r.wantCalls(1)
	r.now = t0.Add(blindFor + time.Minute)
	if got := r.network(StatusReady, home, day); got == nil || !got.Looked {
		t.Errorf("still the answer without a look: %+v", got)
	}
	r.wantCalls(2)
	r.now = r.now.Add(blindFor + time.Minute) // a real one counts for the day
	r.network(StatusReady, home, day)
	r.wantCalls(2)
}

func TestNetwork_withoutKeyOrPublicNetwork(t *testing.T) {
	r := newRig(t)
	for _, p := range []string{"fd12::/64", "192.0.2.0/24", "::ffff:8.8.8.0/120", "fe80::/64"} {
		if _, _, err := r.NetworkWithin(t.Context(), netip.MustParsePrefix(p), day); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, _, err := r.NetworkWithin(t.Context(), netip.Prefix{}, day); !errors.Is(err, ErrInvalid) {
		t.Errorf("no network: %v", err)
	}
	r.ok(r.RemoveKey(t.Context()))
	if got := r.network(StatusOff, home, day); got != nil {
		t.Errorf("without a key: %+v", got)
	}
	r.wantCalls(0)
}

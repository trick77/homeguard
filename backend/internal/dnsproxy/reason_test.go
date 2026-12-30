package dnsproxy

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/services"
)

func TestReason(t *testing.T) {
	const threat = "Blocked: threat"
	clock := newClock()
	frozen := netip.MustParseAddr("192.168.1.30")
	s := newTestServer(records(t, "a.example. 60 IN A 192.168.1.5"), matcher{
		"threat.example": {Blocked: true, Class: filter.Threat, ListID: 5, Rule: "threat.example"},
		"ad.example":     {Blocked: true, Class: filter.Ads, ListID: 3, Rule: "ad.example"},
		"own.example":    {Blocked: true, Source: "block", Rule: "own.example"},
		"home.example":   {Allowed: true, Source: "allow", Rule: "home.example"},
	}, func(o *Options) {
		o.Now, o.Banned = clock.now, banned
		o.Frozen = func(client netip.Addr, name string) (string, bool) { return name, client == frozen }
	})
	s.SetDecoys([]string{"trap.example"})
	s.SetKeepDNS(map[int64]bool{filter.DefaultPolicy: true})
	s.SetServices(map[int64]services.Choice{filter.DefaultPolicy: {Blocked: []string{"tiktok"}}})
	s.SetSafeSearch(map[int64]SafeSearch{filter.DefaultPolicy: {Block: []string{"engine.example"}}})
	s.SetRebindProtection(true)

	const usual = "192.168.1.21"
	for _, tc := range []struct{ client, name, want string }{
		{usual, "threat.example", threat},
		{usual, "trap.example", threat}, // whoever looks for decoys learns nothing
		{usual, "ad.example", "Blocked: ads and trackers"},
		{usual, "own.example", "Blocked: own rule"},
		{usual, "tiktok.com", "Blocked: service"},
		{usual, "dns.google", "Blocked: other DNS resolver"},
		{usual, "engine.example", "Blocked: search engine without safe search"},
		{usual, "new.example", "Blocked: public name with a home address"},
		{usual, "home.example", ""},
		{"192.168.1.30", "new.example", "Blocked: device frozen"},
		{"192.168.1.20", "new.example", "Blocked: device banned"},
		{"192.168.1.20", "threat.example", threat},
	} {
		q := query(tc.name + ".")
		q.SetEdns0(ednsSize, false)
		r := &recorder{addr: udp(tc.client)}
		s.ServeDNS(r, q)
		if got := reasonIn(t, r.msg); got != tc.want {
			t.Errorf("%s for %s: %q, want %q", tc.name, tc.client, got, tc.want)
		}
	}

	r := &recorder{addr: &net.UDPAddr{IP: net.ParseIP(usual), Port: 5000}}
	s.ServeDNS(r, query("ad.example."))
	if r.msg.IsEdns0() != nil {
		t.Error("a client without EDNS got a record of it")
	}

	s.SetPause(clock.now().Add(time.Minute))
	q := query("ad.example.")
	q.SetEdns0(ednsSize, false)
	s.ServeDNS(r, q)
	if got := reasonIn(t, r.msg); got != "" {
		t.Errorf("paused: %q", got)
	}
}

// reasonIn returns the text of the extended error in m, which has to survive the wire, "" for none.
func reasonIn(t *testing.T, m *dns.Msg) string {
	t.Helper()
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var got dns.Msg
	if err := got.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	for _, o := range got.IsEdns0().Option {
		if e, ok := o.(*dns.EDNS0_EDE); ok && e.InfoCode == dns.ExtendedErrorCodeBlocked {
			return e.ExtraText
		}
	}
	return ""
}

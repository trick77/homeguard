package dnsproxy

import (
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/event"
)

func TestLookupPTR(t *testing.T) {
	const reverse = "20.1.168.192.in-addr.arpa."
	home := netip.MustParseAddr("192.168.1.20")
	for name, tc := range map[string]struct {
		local *fake
		ip    netip.Addr
		want  string
	}{
		"found":     {records(t, reverse+" 60 IN PTR Laptop.Home.arpa."), home, "laptop.home.arpa"},
		"mapped":    {records(t, reverse+" 60 IN PTR laptop."), netip.MustParseAddr("::ffff:192.168.1.20"), "laptop"},
		"zone":      {records(t, reverse+" 60 IN PTR laptop."), netip.MustParseAddr("fe80::1%en0"), "laptop"},
		"no record": {records(t), home, ""},
		"root":      {records(t, reverse+" 60 IN PTR ."), home, ""},
		"nxdomain":  {&fake{fn: reply(dns.RcodeNameError)}, home, ""},
		"broken":    {&fake{fn: broken}, home, ""},
		"no addr":   {records(t, reverse+" 60 IN PTR laptop."), netip.Addr{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			up := records(t)
			s := newTestServer(up, nil, func(o *Options) {
				o.Local.Upstream = tc.local
				o.Recorder = event.Func(func(e event.Event) { t.Errorf("reported %+v", e) })
			})
			got, ok := s.LookupPTR(waittest.Context(t), tc.ip)
			if got != tc.want || ok != (tc.want != "") {
				t.Errorf("name = %q, %v, want %q", got, ok, tc.want)
			}
			if up.calls != 0 || s.Stats() != (Stats{}) {
				t.Errorf("other upstream's calls = %d, stats = %+v", up.calls, s.Stats())
			}
		})
	}
}

func TestLookupPTR_withoutALocalUpstream(t *testing.T) {
	up := records(t)
	name, ok := newTestServer(up, nil).LookupPTR(waittest.Context(t), netip.MustParseAddr("192.168.1.20"))
	if ok || name != "" || up.calls != 0 {
		t.Errorf("name = %q, %v after %d calls", name, ok, up.calls)
	}
}

// A public address: its reverse name is not a local one, so a client's query for it goes to the other upstreams.
func TestLookupPTR_doesNotMixWithClientsAnswers(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::7")
	reverse, err := dns.ReverseAddr(ip.String())
	if err != nil {
		t.Fatal(err)
	}
	up := records(t, reverse+" 60 IN PTR host.isp.example.")
	s := newTestServer(up, nil, func(o *Options) {
		o.Local.Upstream = records(t, reverse+" 60 IN PTR laptop.home.arpa.")
	})
	for range 2 {
		if m := ask(s, new(dns.Msg).SetQuestion(reverse, dns.TypePTR)); m.Answer[0].(*dns.PTR).Ptr != "host.isp.example." {
			t.Errorf("client got %v", m)
		}
		if got, _ := s.LookupPTR(waittest.Context(t), ip); got != "laptop.home.arpa" {
			t.Errorf("name = %q", got)
		}
	}
}

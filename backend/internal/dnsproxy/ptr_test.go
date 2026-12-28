package dnsproxy

import (
	"errors"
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
		fails bool // no answer, which is not the same as no name
	}{
		"found": {local: records(t, reverse+" 60 IN PTR Laptop.Home.arpa."), ip: home, want: "laptop.home.arpa"},
		"mapped": {
			local: records(t, reverse+" 60 IN PTR laptop."), ip: netip.MustParseAddr("::ffff:192.168.1.20"), want: "laptop",
		},
		"zone": {
			local: records(t, reverse+" 60 IN PTR laptop."), ip: netip.MustParseAddr("fe80::1%en0"), want: "laptop",
		},
		"no record": {local: records(t), ip: home},
		"root":      {local: records(t, reverse+" 60 IN PTR ."), ip: home},
		"nxdomain":  {local: &fake{fn: reply(dns.RcodeNameError)}, ip: home},
		"servfail":  {local: &fake{fn: reply(dns.RcodeServerFailure)}, ip: home, fails: true},
		"broken":    {local: &fake{fn: broken}, ip: home, fails: true},
		"no addr":   {local: records(t, reverse+" 60 IN PTR laptop."), fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			up := records(t)
			s := newTestServer(up, nil, func(o *Options) {
				o.Local.Upstream = tc.local
				o.Recorder = event.Func(func(e event.Event) { t.Errorf("reported %+v", e) })
			})
			got, ok, err := s.LookupPTR(waittest.Context(t), tc.ip)
			if got != tc.want || ok != (tc.want != "") || (err != nil) != tc.fails {
				t.Errorf("name = %q, %v, %v, want %q", got, ok, err, tc.want)
			}
			if up.calls != 0 || s.Stats() != (Stats{CacheSize: 100}) {
				t.Errorf("other upstream's calls = %d, stats = %+v", up.calls, s.Stats())
			}
		})
	}
}

func TestLookupPTR_withoutALocalUpstream(t *testing.T) {
	up := records(t)
	name, ok, err := newTestServer(up, nil).LookupPTR(waittest.Context(t), netip.MustParseAddr("192.168.1.20"))
	if ok || name != "" || !errors.Is(err, errNoLocalUpstream) || up.calls != 0 {
		t.Errorf("name = %q, %v, %v after %d calls", name, ok, err, up.calls)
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
		if got, _, _ := s.LookupPTR(waittest.Context(t), ip); got != "laptop.home.arpa" {
			t.Errorf("name = %q", got)
		}
	}
}

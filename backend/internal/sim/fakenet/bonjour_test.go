package fakenet

import (
	"testing"

	"github.com/miekg/dns"
)

func TestAnnounce_withoutTheAddress(t *testing.T) {
	if err := Announce(t.Context(), "none0", newWorld(t).Laptop()); err == nil {
		t.Error("announced from an address that is not there")
	}
}

func TestAnnouncement(t *testing.T) {
	d := newWorld(t).Laptop()
	m := announcement(d)
	if _, err := m.Pack(); err != nil {
		t.Fatal(err)
	}
	host := ""
	var addrs []string
	for _, rr := range m.Answer {
		switch rr := rr.(type) {
		case *dns.SRV:
			host = rr.Target
		case *dns.AAAA:
			if rr.Hdr.Name != host {
				t.Errorf("an address of %q, want %q", rr.Hdr.Name, host)
			}
			addrs = append(addrs, rr.AAAA.String())
		}
	}
	if !m.Response || len(addrs) != 2 || addrs[0] != d.Link().String() || addrs[1] != d.Border().String() {
		t.Errorf("announcement = %v", m)
	}
}

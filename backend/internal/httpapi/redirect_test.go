package httpapi

import (
	"net/http"
	"testing"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/redirect"
)

func TestRedirectCheck(t *testing.T) {
	f := signedIn(t)
	c := parse[redirect.Check](t, f.call("POST", "redirect-check", "", http.StatusCreated))
	f.redirect.Asked(redirect.Query{Name: c.Names.IPv4, Qtype: dns.TypeA, Served: true})
	f.redirect.Asked(redirect.Query{Name: c.Names.Direct, Qtype: dns.TypeA, Served: true})
	got := get[redirect.Check](f, "redirect-check/"+c.ID)
	if got.IPv4 != redirect.Redirected || got.IPv6 != redirect.Missing || !got.Finished {
		t.Errorf("check = %+v", got)
	}
	f.call("GET", "redirect-check/unknown", "", http.StatusNotFound)
}

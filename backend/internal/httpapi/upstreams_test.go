package httpapi

import (
	"slices"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/dnsproxy"
)

func TestUpstreams(t *testing.T) {
	f := signedIn(t)
	want := func(body string) {
		t.Helper()
		if got := strings.TrimSpace(f.call("GET", "upstreams", "", 200).Body.String()); got != body {
			t.Errorf("upstreams = %s, want %s", got, body)
		}
	}
	const (
		first  = `{"id":1,"address":"https://192.0.2.1","encrypted":true,"dnssec":"unknown","checkedAt":null}`
		second = `{"id":2,"address":"192.0.2.2:53","encrypted":false,"dnssec":"unknown","checkedAt":null}`
	)
	want(`{"upstreams":[` + first + `,` + second + `]}`)

	// By the full address: two accounts of one resolver are two upstreams.
	f.dnssec = map[string]dnsproxy.DNSSEC{
		"https://192.0.2.1/key/dns-query": dnsproxy.DNSSECValidates, "192.0.2.2:53": dnsproxy.DNSSECDoesNot,
	}
	added := f.call("POST", "upstreams", `{"address":"https://192.0.2.1/s3cret/dns-query?key=k3y"}`, 201).Body.String()
	const third = `{"id":3,"address":"https://192.0.2.1","encrypted":true,"dnssec":"unknown","checkedAt":null}`
	if strings.TrimSpace(added) != third {
		t.Errorf("added = %s, want %s", added, third)
	}
	f.call("PUT", "upstreams/order", `{"ids":[2,3,1]}`, 204)
	const at = `","checkedAt":"2026-03-01T12:30:00Z"}`
	want(`{"upstreams":[{"id":2,"address":"192.0.2.2:53","encrypted":false,"dnssec":"does_not` + at + `,` + third +
		`,{"id":1,"address":"https://192.0.2.1","encrypted":true,"dnssec":"validates` + at + `]}`)

	f.call("POST", "upstreams", `{"address":"https://192.0.2.1/s3cret/dns-query?key=k3y"}`, 409)
	f.call("POST", "upstreams", `{"address":"https://dns.example/s3cret"}`, 400)
	f.call("PUT", "upstreams/order", `{"ids":[2,3]}`, 400)
	f.call("PUT", "upstreams/order", `{}`, 400)
	f.probeErr = dnsproxy.CheckError("The upstream's certificate does not name the address.")
	if b := f.call("POST", "upstreams", `{"address":"tls://192.0.2.4/"}`, 400).Body.String(); strings.Contains(b, "certificate") {
		t.Errorf("asked an address it cannot read: %s", b)
	}
	refusal := parse[struct{ Error string }](t, f.call("POST", "upstreams", `{"address":"tls://192.0.2.4"}`, 400))
	if refusal.Error != "The upstream's certificate does not name the address." {
		t.Errorf("no answer = %q", refusal.Error)
	}

	f.call("DELETE", "upstreams/1", "", 204)
	f.call("DELETE", "upstreams/1", "", 404)
	f.call("DELETE", "upstreams/2", "", 204)
	f.call("DELETE", "upstreams/3", "", 400) // the last one
	want(`{"upstreams":[` + third + `]}`)
	for _, s := range []string{"s3cret", "k3y", "/key/"} {
		if strings.Contains(f.bodies.String(), s) || strings.Contains(f.log.String(), s) {
			t.Errorf("%q got out", s)
		}
	}
}

func TestOverview_currentUpstreams(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "upstreams", `{"address":"tls://192.0.2.3"}`, 201)
	f.call("DELETE", "upstreams/1", "", 204)
	got := get[overviewBody](f, "overview").Upstreams
	if want := []upstreamBody{{"192.0.2.2:53", false}, {"tls://192.0.2.3:853", true}}; !slices.Equal(got, want) {
		t.Errorf("upstreams = %+v, want %+v", got, want)
	}
}

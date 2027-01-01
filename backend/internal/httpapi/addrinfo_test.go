package httpapi

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/addrinfo"
)

const lensKey = "lens-s3cret-key"

// fakeGateway answers with status and body.
type fakeGateway struct {
	calls  int
	status int
	body   string
}

func (g *fakeGateway) RoundTrip(r *http.Request) (*http.Response, error) {
	g.calls++
	return &http.Response{
		StatusCode: g.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(g.body)), Request: r,
	}, nil
}

// askGateway has an address rated, as the check of the home's own does.
func (f *fixture) askGateway() {
	f.t.Helper()
	_, _, err := f.addresses.LookupWithin(f.t.Context(), []string{"203.0.113.7"}, 0)
	f.ok(err)
}

func TestAddrInfo_key(t *testing.T) {
	f := signedIn(t)
	state := func(want addrInfoBody) {
		t.Helper()
		if got := get[addrInfoBody](f, "addrinfo"); got != want {
			t.Errorf("state = %+v, want %+v", got, want)
		}
	}
	state(addrInfoBody{Status: addrinfo.StatusOff})
	for _, body := range []string{
		`{}`, `{"key":""}`, `{"key":" "}`, `{"key":"a b"}`, `{"key":"a\n"}`, `{"key":"` + strings.Repeat("k", 513) + `"}`,
	} {
		f.call("PUT", "addrinfo", body, http.StatusBadRequest)
	}
	state(addrInfoBody{Status: addrinfo.StatusOff})

	f.call("PUT", "addrinfo", `{"key":"`+lensKey+`"}`, http.StatusNoContent)
	state(addrInfoBody{KeySet: true, Status: addrinfo.StatusReady})
	f.gateway.status, f.gateway.body = http.StatusBadGateway, `{"error":"`+lensKey+`"}`
	f.askGateway()
	state(addrInfoBody{
		KeySet: true, Status: addrinfo.StatusFailing, LastError: "the gateway answered with status 502 (***)",
	})

	f.gateway.status = http.StatusTooManyRequests
	f.gateway.body = `{"error":"quota_exceeded","detail":{"reset_at":"2026-04-01T00:00:00Z"}}`
	f.askGateway()
	if got := f.call("GET", "addrinfo", "", http.StatusOK).Body.String(); strings.TrimSpace(got) !=
		`{"keySet":true,"status":"quota","lastError":"","quotaResetAt":"2026-04-01T00:00:00Z",`+
			`"networksAt":null,"networksError":""}` {
		t.Errorf("state = %s", got)
	}

	f.call("DELETE", "addrinfo", "", http.StatusNoContent)
	state(addrInfoBody{Status: addrinfo.StatusOff})
	if strings.Contains(f.bodies.String(), lensKey) || strings.Contains(f.log.String(), lensKey) {
		t.Error("the key got out")
	}
}

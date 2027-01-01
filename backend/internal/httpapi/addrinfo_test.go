package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/addrinfo"
)

const lensKey = "lens-s3cret-key"

// fakeGateway knows every address as malicious, or answers with status and body.
type fakeGateway struct {
	calls  [][]string
	status int // 0 for 200
	body   string
}

func (g *fakeGateway) RoundTrip(r *http.Request) (*http.Response, error) {
	var b struct{ Queries []string }
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		return nil, err
	}
	g.calls = append(g.calls, b.Queries)
	status, body := g.status, g.body
	if status == 0 {
		matches := make([]string, 0, len(b.Queries))
		for _, q := range b.Queries {
			matches = append(matches, fmt.Sprintf(`{"query":%q,"matched_prefix":"203.0.112.0/20","prefix_country_code":"DE",
				"ip_class":"hosting","hostname":"host.example","threat":{"level":"malicious","feed_count":4}}`, q))
		}
		status, body = http.StatusOK, `{"results":[{"asn":64500,"as":{"asn":64500,"organization":"Example Hosting",
			"country_code":"CH","category":"hosting","network_role":"stub","reputation":{"level":"evil",
			"flagged_percent":12.5}},"matches":[`+strings.Join(matches, ",")+`]}],"unmatched":[],"invalid":[]}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (f *fixture) rowCount(table string) (n int) {
	f.t.Helper()
	f.ok(f.st.DB.QueryRowContext(f.t.Context(), `SELECT count(*) FROM `+table).Scan(&n))
	return n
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
	f.call("POST", "addrinfo/lookup", `{"addresses":["203.0.113.7"]}`, http.StatusOK)
	state(addrInfoBody{
		KeySet: true, Status: addrinfo.StatusFailing, LastError: "the gateway answered with status 502 (***)",
	})

	f.gateway.status = http.StatusTooManyRequests
	f.gateway.body = `{"error":"quota_exceeded","detail":{"reset_at":"2026-04-01T00:00:00Z"}}`
	f.call("POST", "addrinfo/lookup", `{"addresses":["203.0.113.7"]}`, http.StatusOK)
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

func TestAddrInfo_lookup(t *testing.T) {
	f := signedIn(t)
	f.call("PUT", "addrinfo", `{"key":"`+lensKey+`"}`, http.StatusNoContent)
	got := f.call("POST", "addrinfo/lookup", `{"addresses":["203.0.113.7","192.168.1.1","nonsense"]}`, http.StatusOK)
	const want = `{"details":[{"address":"203.0.113.7","checkedAt":"2026-03-01T12:30:00Z","routed":true,"asn":64500,` +
		`"organization":"Example Hosting","asCountry":"CH","category":"hosting","networkRole":"stub",` +
		`"prefix":"203.0.112.0/20","prefixCountry":"DE","ipClass":"hosting","hostname":"host.example",` +
		`"threat":"malicious","feedCount":4,"reputation":"evil","flaggedPercent":12.5}],"status":"ready"}`
	if s := strings.TrimSpace(got.Body.String()); s != want {
		t.Errorf("lookup = %s\nwant %s", s, want)
	}

	none := f.call("POST", "addrinfo/lookup", `{"addresses":["10.0.0.1"]}`, http.StatusOK)
	if s := strings.TrimSpace(none.Body.String()); s != `{"details":[],"status":"ready"}` {
		t.Errorf("lookup of a private address = %s", s)
	}
	for _, body := range []string{
		`{}`, `{"addresses":[]}`, `{"addresses":["203.0.113.7"` + strings.Repeat(`,"203.0.113.7"`, 25) + `]}`,
	} {
		f.call("POST", "addrinfo/lookup", body, http.StatusBadRequest)
	}
	f.call("POST", "addrinfo/lookup", `{"addresses":["203.0.113.7"]}`, http.StatusOK) // known
	if len(f.gateway.calls) != 1 || !slices.Equal(f.gateway.calls[0], []string{"203.0.113.7"}) {
		t.Errorf("the gateway was asked %v", f.gateway.calls)
	}
	f.now = f.now.Add(time.Second)
	f.call("POST", "addrinfo/lookup", `{"addresses":["203.0.113.7"],"fresh":true}`, http.StatusOK)
	if len(f.gateway.calls) != 2 {
		t.Errorf("asked to look again, the gateway was asked %v", f.gateway.calls)
	}
}

// What is stored comes with the rows whose answer it is about, however the address was spelled in the lookup.
func TestAddrInfo_rows(t *testing.T) {
	f := signedIn(t)
	f.household()
	for i, ip := range []string{"2001:db8::7", "203.0.113.8", "192.168.1.5", "0.0.0.0", ""} {
		f.query(time.Duration(i+1)*time.Minute, 1, "bad.example", "allowed", "", nil)
		f.exec(`UPDATE query SET answer_ip = ? WHERE id = ?`, ip, i+1)
	}
	f.call("PUT", "addrinfo", `{"key":"`+lensKey+`"}`, http.StatusNoContent)
	f.call("POST", "addrinfo/lookup", `{"addresses":["2001:0DB8:0000:0000:0000:0000:0000:0007"]}`, http.StatusOK)

	check := func(where, ip string, info *addrinfo.Info, public bool) {
		t.Helper()
		if wantPublic := ip == "2001:db8::7" || ip == "203.0.113.8"; public != wantPublic {
			t.Errorf("%s: %q public = %v", where, ip, public)
		}
		if ip != "2001:db8::7" {
			if info != nil {
				t.Errorf("%s: %q has details %+v", where, ip, info)
			}
			return
		}
		if info == nil || info.Address != ip || info.ASN != 64500 || !info.CheckedAt.Equal(t0) {
			t.Errorf("%s: details = %+v", where, info)
		}
	}
	for range 2 {
		qs, ls := get[queriesBody](f, "queries").Queries, get[incidentDetail](f, "incidents/1").Lookups
		if len(qs) != 5 || len(ls) != 5 {
			t.Fatalf("%d queries, %d lookups", len(qs), len(ls))
		}
		for _, q := range qs {
			check("query log", q.AnswerIP, q.AnswerInfo, q.AnswerPublic)
		}
		for _, l := range ls {
			check("incident", l.AnswerIP, l.AnswerInfo, l.AnswerPublic)
		}
		// Once more with stale details and without a key.
		f.now = t0.Add(20 * 24 * time.Hour)
		f.call("DELETE", "addrinfo", "", http.StatusNoContent)
	}
}

func TestAddrInfo_raisesNothing(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.signals()
	f.exec(`INSERT INTO channel (id, name, url_enc) VALUES (1, 'phone', x'00')`)
	tables := []string{"incident", "signal", "delivery"}
	var before []int
	for _, table := range tables {
		before = append(before, f.rowCount(table))
	}
	f.call("PUT", "addrinfo", `{"key":"`+lensKey+`"}`, http.StatusNoContent)
	b := parse[addrLookupBody](t, f.call("POST", "addrinfo/lookup", `{"addresses":["203.0.113.7"]}`, http.StatusOK))
	if len(b.Details) != 1 || b.Details[0].Threat != addrinfo.ThreatMalicious {
		t.Fatalf("details = %+v", b.Details)
	}
	for i, table := range tables {
		if n := f.rowCount(table); n != before[i] {
			t.Errorf("%s has %d rows, had %d", table, n, before[i])
		}
	}
}

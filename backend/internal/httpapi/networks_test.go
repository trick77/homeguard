package httpapi

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/asnet"
)

// noNetworks is a host that cannot be reached.
type noNetworks struct{}

func (noNetworks) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no route")
}

// knowNetworks lets the networks read a kept file.
func (f *fixture) knowNetworks() {
	f.t.Helper()
	f.ok(os.WriteFile(filepath.Join(f.dataDir, "networks.jsonl"), []byte(
		// With more than is read, as the files of older versions.
		`{"asn":64500,"name":"Example Hosting","handle":"EXAMPLE","country":"CH","connected":true,"providers":[64501]}
{"asn":64500,"prefixes":["203.0.113.0/24","10.0.0.0/8"]}
`), 0o600))
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan struct{})
	go func() { f.networks.Run(ctx); close(done) }()
	f.t.Cleanup(func() { cancel(); <-done })
	waittest.For(f.t, "the networks", func() bool { return !f.networks.State().UpdatedAt.IsZero() })
}

func TestNetworks(t *testing.T) {
	f := signedIn(t)
	f.household()
	for i, ip := range []string{"203.0.113.7", "198.51.100.1", "10.0.0.1", ""} {
		f.query(time.Duration(i+1)*time.Minute, 1, "bad.example", "allowed", "", nil)
		f.exec(`UPDATE query SET answer_ip = ? WHERE id = ?`, ip, i+1)
	}
	check := func(known bool) {
		t.Helper()
		got := map[string]*asnet.Network{}
		for _, q := range get[queriesBody](f, "queries").Queries {
			got["query "+q.AnswerIP] = q.AnswerNetwork
		}
		for _, l := range get[incidentDetail](f, "incidents/1").Lookups {
			got["lookup "+l.AnswerIP] = l.AnswerNetwork
		}
		if len(got) != 8 {
			t.Fatalf("%d rows", len(got))
		}
		for row, n := range got {
			switch {
			case !known || !strings.HasSuffix(row, " 203.0.113.7"):
				if n != nil { // also of 10.0.0.1, whoever announces it
					t.Errorf("%s is in %+v", row, n)
				}
			case n == nil || *n != asnet.Network{ASN: 64500, Name: "Example Hosting", Country: "CH"}:
				t.Errorf("%s is in %+v", row, n)
			}
		}
	}
	check(false)
	f.knowNetworks()
	check(true)

	if s := get[addrInfoBody](f, "addrinfo"); s.NetworksAt == nil || s.NetworksError != "" {
		t.Errorf("state = %+v", s)
	}
	// The file is gone bad since: the rows come all the same, with what is in memory.
	f.ok(os.Truncate(filepath.Join(f.dataDir, "networks.jsonl"), 0))
	for _, q := range get[queriesBody](f, "queries").Queries {
		if q.AnswerIP == "203.0.113.7" && (q.AnswerNetwork == nil || *q.AnswerNetwork != asnet.Network{ASN: 64500}) {
			t.Errorf("with a bad file: %+v", q.AnswerNetwork)
		}
	}
	if got := get[incidentDetail](f, "incidents/1").Lookups; len(got) != 4 {
		t.Errorf("with a bad file: %d lookups", len(got))
	}
	if f.gateway.calls != 0 {
		t.Errorf("the gateway was asked %d times", f.gateway.calls)
	}
}

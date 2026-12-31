package httpapi

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/homeguard/internal/addrinfo"
	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/llm"
	"github.com/trick77/homeguard/internal/update"
)

// feature is the one with this id.
func (b featuresBody) feature(t *testing.T, id string) featureBody {
	t.Helper()
	i := slices.IndexFunc(b.Features, func(f featureBody) bool { return f.ID == id })
	if i < 0 {
		t.Fatalf("no feature %q in %+v", id, b.Features)
	}
	return b.Features[i]
}

func (f *fixture) wantFeature(id, state, detail string) {
	f.t.Helper()
	want := featureBody{ID: id, State: state, Detail: detail}
	if got := get[featuresBody](f, "features").feature(f.t, id); got != want {
		f.t.Errorf("feature = %+v, want %+v", got, want)
	}
}

func TestFeatures_allOnAndAllOff(t *testing.T) {
	f := newTokenFixture(t, apiToken)
	f.session = f.call("POST", "auth/setup", `{"password":"correct horse"}`, http.StatusNoContent).Result().Cookies()[0]
	want := func(want ...featureBody) {
		t.Helper()
		if got := get[featuresBody](f, "features").Features; !slices.Equal(got, want) {
			t.Errorf("features = %+v\nwant %+v", got, want)
		}
	}

	f.model.Model = "some-model"
	f.call("PUT", "addrinfo", `{"key":"`+lensKey+`"}`, http.StatusNoContent)
	f.call("PUT", "dns", dnsJSON, http.StatusOK)
	f.call("POST", "channels", `{"name":"phone","url":"ntfy://ntfy.example/topic"}`, http.StatusCreated)
	f.call("POST", "decoys", `{"name":"trap.example"}`, http.StatusCreated)
	want(
		featureBody{"model", "on", "some-model"},
		featureBody{"addrinfo", "on", ""},
		featureBody{"rdap", "on", ""},
		featureBody{"weekly_summary", "on", ""},
		featureBody{"rebind", "on", ""},
		featureBody{"channels", "on", "1 of 1 on"},
		featureBody{"decoys", "on", "1 name"},
		featureBody{"update_check", "on", ""},
		featureBody{"api", "on", "read only"},
	)

	f.model = llm.State{Status: llm.StatusMissing, TextStatus: llm.StatusMissing}
	f.call("DELETE", "addrinfo", "", http.StatusNoContent)
	f.call("PUT", "behaviour", `{"sensitivity":"low","digestHour":0,"rdap":false,"weeklySummary":false}`, http.StatusOK)
	f.call("PUT", "dns", strings.Replace(dnsJSON, `"rebindProtection":true`, `"rebindProtection":false`, 1), http.StatusOK)
	f.call("DELETE", "channels/1", "", http.StatusNoContent)
	f.call("DELETE", "decoys/1", "", http.StatusNoContent)
	f.call("PUT", "update", `{"enabled":false}`, http.StatusNoContent)
	want(
		featureBody{"model", "off", ""},
		featureBody{"addrinfo", "off", ""},
		featureBody{"rdap", "off", ""},
		featureBody{"weekly_summary", "off", ""},
		featureBody{"rebind", "off", ""},
		featureBody{"channels", "off", "none set up"},
		featureBody{"decoys", "off", ""},
		featureBody{"update_check", "off", ""},
		featureBody{"api", "on", "read only"}, // configured, not switched
	)
}

// The two switches are read from the same settings: they must not be mixed up.
func TestFeatures_behaviourSwitches(t *testing.T) {
	f := signedIn(t)
	f.call("PUT", "behaviour", `{"sensitivity":"low","digestHour":0,"rdap":true,"weeklySummary":false}`, http.StatusOK)
	f.wantFeature("rdap", "on", "")
	f.wantFeature("weekly_summary", "off", "")
}

func TestFeatures_counts(t *testing.T) {
	f := signedIn(t)
	for _, name := range []string{"a", "b", "c"} {
		f.call("POST", "channels", `{"name":"`+name+`","url":"ntfy://ntfy.example/`+name+`"}`, http.StatusCreated)
		f.call("POST", "decoys", `{"name":"`+name+`.example"}`, http.StatusCreated)
	}
	f.wantFeature("decoys", "on", "3 names")
	f.call("PUT", "channels/2", `{"enabled":false}`, http.StatusNoContent)
	f.wantFeature("channels", "on", "2 of 3 on")
	f.exec(`UPDATE channel SET enabled = 0`)
	f.wantFeature("channels", "off", "0 of 3 on")
}

func TestFeatures_token(t *testing.T) {
	f := newTokenFixture(t, apiToken)
	f.call("GET", "features", "", http.StatusUnauthorized)
	f.bearer = "Bearer " + apiToken
	f.wantFeature("api", "on", "read only")
}

func TestFeatures_noToken(t *testing.T) {
	signedIn(t).wantFeature("api", "off", "")
}

func TestFeatures_failing(t *testing.T) {
	const (
		channelURL = "ntfy://alice:s3cretpass@ntfy.example/t0pic-name"
		modelError = "the model said nonsense"
		sendError  = "the push service is down"
	)
	f := newTokenFixture(t, apiToken)
	f.session = f.call("POST", "auth/setup", `{"password":"correct horse"}`, http.StatusNoContent).Result().Cookies()[0]

	f.model = llm.State{Model: "some-model", Status: llm.StatusFailing, LastError: modelError}
	f.wantFeature("model", "failing", "")
	f.model.Status = llm.StatusBudget
	f.wantFeature("model", "failing", "daily budget used up")

	for _, c := range []struct {
		status                 int
		body, wantStatus, want string
	}{
		{http.StatusUnauthorized, `{"error":"invalid_key"}`, addrinfo.StatusKeyRefused, "key refused"},
		{
			http.StatusTooManyRequests, `{"error":"quota_exceeded","detail":{"reset_at":"2026-04-01T00:00:00Z"}}`,
			addrinfo.StatusQuota, "monthly quota used up",
		},
		{http.StatusBadGateway, `{"error":"` + lensKey + `"}`, addrinfo.StatusFailing, ""},
	} {
		// Storing the key again ends the state before.
		f.call("PUT", "addrinfo", `{"key":"`+lensKey+`"}`, http.StatusNoContent)
		f.gateway.status, f.gateway.body = c.status, c.body
		f.call("POST", "addrinfo/lookup", `{"addresses":["203.0.113.7"]}`, http.StatusOK)
		if s := get[addrInfoBody](f, "addrinfo").Status; s != c.wantStatus {
			t.Fatalf("addrinfo is %q, want %q", s, c.wantStatus)
		}
		f.wantFeature("addrinfo", "failing", c.want)
	}

	// A channel that fails is still one that is on.
	f.sendErr = errors.New(sendError)
	f.call("POST", "channels", `{"name":"phone","url":"`+channelURL+`"}`, http.StatusCreated)
	f.call("POST", "channels/1/test", "", http.StatusOK)
	f.wantFeature("channels", "on", "1 of 1 on")

	// Every source has an error to tell by now.
	gatewayError := get[addrInfoBody](f, "addrinfo").LastError
	pushError := get[channelsBody](f, "channels").Channels[0].LastError
	if gatewayError == "" || pushError == "" {
		t.Fatalf("no error to look for: gateway %q, channel %q", gatewayError, pushError)
	}
	body := f.call("GET", "features", "", http.StatusOK).Body.String()
	for _, s := range []string{
		apiToken, lensKey, channelURL, "s3cretpass", "t0pic-name", modelError, sendError, gatewayError, pushError,
	} {
		if strings.Contains(body, s) {
			t.Errorf("%q got out: %s", s, body)
		}
	}
}

// brokenGitHub answers nothing.
type brokenGitHub struct{}

func (brokenGitHub) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no route to GitHub")
}

func TestFeatures_updateCheck(t *testing.T) {
	f := newFixture(t)
	log := slog.New(slog.DiscardHandler)
	addresses, err := addrinfo.New(addrinfo.Options{
		DB: f.st.DB, Log: log, Key: bytes.Repeat([]byte{8}, 32), URL: "https://gateway.example",
		HTTP: &http.Client{Transport: &f.gateway},
	})
	f.ok(err)
	// The fixture's checker always gets an answer and is a release: the handler alone, with another one.
	newChecker := func(version string) *update.Checker {
		return update.New(update.Options{
			DB: f.st.DB, Log: log, Version: version, HTTP: &http.Client{Transport: brokenGitHub{}},
		})
	}
	want := func(c *update.Checker, state, detail string) {
		t.Helper()
		a := api{Options: Options{
			AddrInfo: addresses, Behaviour: f.engine, Incidents: f.tracker, Update: c,
			DNSConf: dnsconf.New(dnsconf.Options{DB: f.st.DB, Log: log}),
		}}
		rec := httptest.NewRecorder()
		handler(a.features).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/features", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("features = %d %s", rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "no route") {
			t.Errorf("the error got out: %s", rec.Body)
		}
		got := parse[featuresBody](t, rec).feature(t, "update_check")
		if want := (featureBody{ID: "update_check", State: state, Detail: detail}); got != want {
			t.Errorf("feature = %+v, want %+v", got, want)
		}
	}

	release := newChecker("0.1.0")
	want(release, "on", "")
	f.ok(release.Check(t.Context()))
	if s, err := release.State(t.Context()); err != nil || s.LastError == "" {
		t.Fatalf("state = %+v, %v, want an error in it", s, err)
	}
	want(release, "failing", "")
	want(newChecker("dev"), "off", "this build is no release") // the switch is on

	f.ok(release.SetEnabled(t.Context(), false))
	want(release, "off", "") // the last error is of no interest any more
	want(newChecker("dev"), "off", "this build is no release")
}

// A source that cannot be read fails the request, it is not shown as off.
func TestFeatures_sourceFails(t *testing.T) {
	f := signedIn(t)
	f.exec(`DROP TABLE decoy`)
	f.call("GET", "features", "", http.StatusInternalServerError)
}

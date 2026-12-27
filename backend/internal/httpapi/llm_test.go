package httpapi

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/llm"
)

func TestReasons_model(t *testing.T) {
	f := signedIn(t)
	f.serveList(filter.Threat, "bad.example")
	for _, tc := range []struct {
		status, textStatus string
		state              string
		reasons            []string
	}{
		{llm.StatusOK, llm.StatusOK, "calm", nil},
		{llm.StatusMissing, llm.StatusOK, "degraded", []string{"No model is set up, signals are not rated"}},
		{llm.StatusFailing, llm.StatusOK, "degraded", []string{"The model did not answer, signals are not rated"}},
		{llm.StatusBudget, llm.StatusBudget, "degraded", []string{"The model's daily budget is used up"}},
		// Only texts are missing then.
		{llm.StatusOK, llm.StatusMissing, "calm", nil},
		{llm.StatusOK, llm.StatusFailing, "calm", nil},
	} {
		f.model = llm.State{Status: tc.status, TextStatus: tc.textStatus}
		f.wantOverview(tc.state, tc.reasons...)
		if got := get[signalsBody](f, "signals").Reasons; !slices.Equal(got, tc.reasons) {
			t.Errorf("%s: signals' reasons = %q, want %q", tc.status, got, tc.reasons)
		}
	}

	f.model = llm.State{Status: llm.StatusMissing}
	f.dropped = 1
	f.wantOverview("degraded", "Log entries were dropped in the last hour", "No model is set up, signals are not rated")
}

func TestModel(t *testing.T) {
	f := signedIn(t)
	f.model = llm.State{
		Model: "small", TextModel: "large", Status: llm.StatusFailing, TextStatus: llm.StatusOK, LastError: "status 500",
		LastOK: t0.In(time.FixedZone("", 3600)), CallsToday: 12, DailyCalls: 200,
	}
	want := `{"model":"small","textModel":"large","status":"failing","textStatus":"ok","lastError":"status 500",` +
		`"lastOkAt":"2026-03-01T12:30:00Z","callsToday":12,"dailyCalls":200}`
	if got := strings.TrimSpace(f.call("GET", "model", "", 200).Body.String()); got != want {
		t.Errorf("model = %s, want %s", got, want)
	}
	f.model.LastOK = time.Time{}
	if got := get[map[string]any](f, "model"); got["lastOkAt"] != nil {
		t.Errorf("lastOkAt = %v, want null", got["lastOkAt"])
	}
}

func TestModel_withoutAService(t *testing.T) {
	rec := httptest.NewRecorder()
	handler(api{}.model).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/model", nil))
	want := modelBody{Status: llm.StatusMissing, TextStatus: llm.StatusMissing}
	if got := parse[modelBody](t, rec); rec.Code != http.StatusOK || got != want {
		t.Errorf("model = %d %+v, want %+v", rec.Code, got, want)
	}
}

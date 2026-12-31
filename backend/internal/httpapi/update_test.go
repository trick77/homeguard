package httpapi

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"
)

// newRelease is GitHub with release 0.2.0.
type newRelease struct{}

func (newRelease) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
		Body: io.NopCloser(strings.NewReader(`{"tag_name":"0.2.0"}`)),
	}, nil
}

func TestUpdate(t *testing.T) {
	f := signedIn(t)
	if b := get[updateBody](f, "update"); b != (updateBody{Version: "v1", Supported: true, Enabled: true, Shown: true}) {
		t.Errorf("before the first answer: %+v", b)
	}
	if v := get[overviewBody](f, "overview").NewVersion; v != "" {
		t.Errorf("overview before the first answer: %q", v)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.updates.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waittest.For(t, "the first answer", func() bool { return get[updateBody](f, "update").Available })

	b := get[updateBody](f, "update")
	if b.Latest != "0.2.0" || b.NotesURL != "https://github.com/trick77/homeguard/releases/tag/0.2.0" ||
		b.CheckedAt == nil || b.LastError != "" {
		t.Errorf("update = %+v", b)
	}
	if v := get[overviewBody](f, "overview").NewVersion; v != "0.2.0" {
		t.Errorf("overview = %q", v)
	}

	f.call("PUT", "update", `{}`, http.StatusBadRequest) // must not switch it off
	if !get[updateBody](f, "update").Enabled {
		t.Error("a body without enabled switched it off")
	}
	f.call("PUT", "update", `{"enabled":false}`, http.StatusNoContent)
	if b := get[updateBody](f, "update"); b.Enabled || b.Available {
		t.Errorf("switched off: %+v", b)
	}
	if v := get[overviewBody](f, "overview").NewVersion; v != "" {
		t.Errorf("overview, switched off: %q", v)
	}

	f.call("POST", "update/check", "", http.StatusNoContent)
	if b := get[updateBody](f, "update"); b.Enabled || !b.Shown || !b.Available {
		t.Errorf("asked by hand, switched off: %+v", b)
	}
}

func TestInstallUpdate_notThePackage(t *testing.T) {
	f := signedIn(t)
	f.call("POST", "update/check", "", http.StatusNoContent)
	if b := get[updateBody](f, "update"); !b.Available || b.Installable || b.Installing {
		t.Errorf("update = %+v", b)
	}
	f.call("POST", "update/install", `{"version":"0.2.0"}`, http.StatusConflict)
}

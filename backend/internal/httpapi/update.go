package httpapi

import (
	"net/http"
	"time"
)

type updateBody struct {
	Version   string     `json:"version"`   // the running one
	Supported bool       `json:"supported"` // false: this build is no release and never asks
	Enabled   bool       `json:"enabled"`
	Latest    string     `json:"latest"` // "" before the first answer
	NotesURL  string     `json:"notesUrl"`
	Shown     bool       `json:"shown"`     // the last check counts: enabled, or asked by hand since the switch was set
	Available bool       `json:"available"` // latest is newer, and shown
	CheckedAt *time.Time `json:"checkedAt"` // null before the first answer
	LastError string     `json:"lastError"` // "" when the last check went well
}

func (a api) update(w http.ResponseWriter, r *http.Request) error {
	s, err := a.Update.State(r.Context())
	if err != nil {
		return err
	}
	return ok(w, updateBody{
		Version: a.Version, Supported: s.Supported, Enabled: s.Enabled, Latest: s.Latest, NotesURL: s.NotesURL,
		Shown: s.Shown, Available: s.Available, CheckedAt: optional(s.CheckedAt), LastError: s.LastError,
	})
}

// checkUpdate waits for GitHub's answer. GET /update has it, a failure included.
func (a api) checkUpdate(w http.ResponseWriter, r *http.Request) error {
	return done(w, a.Update.Check(r.Context()))
}

func (a api) setUpdate(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[enabledBody](w, r)
	if err != nil {
		return err
	}
	if b.Enabled == nil {
		return badRequest("enabled is missing")
	}
	return done(w, a.Update.SetEnabled(r.Context(), *b.Enabled))
}

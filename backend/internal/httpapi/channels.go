package httpapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/homeguard/internal/incident"
)

type channelBody struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Service    string     `json:"service"`
	Enabled    bool       `json:"enabled"`
	LastResult string     `json:"lastResult"`
	LastError  string     `json:"lastError"`
	LastAt     *time.Time `json:"lastAt"`
}

func newChannelBody(c incident.Channel) channelBody {
	return channelBody{
		ID: c.ID, Name: c.Name, Service: c.Service, Enabled: c.Enabled,
		LastResult: c.LastResult, LastError: c.LastError, LastAt: optional(c.LastAt),
	}
}

type channelsBody struct {
	Channels []channelBody `json:"channels"`
}

func (a api) channels(w http.ResponseWriter, r *http.Request) error {
	cs, err := a.Incidents.Channels(r.Context())
	if err != nil {
		return err
	}
	b := channelsBody{Channels: make([]channelBody, 0, len(cs))}
	for _, c := range cs {
		b.Channels = append(b.Channels, newChannelBody(c))
	}
	return ok(w, b)
}

type addChannelBody struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

func (a api) addChannel(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[addChannelBody](w, r)
	if err != nil {
		return err
	}
	c, err := a.Incidents.AddChannel(r.Context(), b.Name, b.URL)
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusCreated, newChannelBody(c))
	return nil
}

func (a api) switchChannel(w http.ResponseWriter, r *http.Request) error {
	id, on, err := decodeSwitch(w, r)
	if err != nil {
		return err
	}
	return done(w, a.Incidents.SetChannelEnabled(r.Context(), id, on))
}

func (a api) deleteChannel(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Incidents.DeleteChannel(r.Context(), id))
}

type testBody struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// testChannel answers 200 for a failed send too: the request did what it was asked for.
func (a api) testChannel(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	err = a.Incidents.TestChannel(r.Context(), id)
	switch {
	case errors.Is(err, incident.ErrNotFound):
		return err
	case err != nil:
		return ok(w, testBody{Error: err.Error()})
	}
	return ok(w, testBody{OK: true})
}

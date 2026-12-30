package httpapi

import (
	"net/http"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/homeguard/internal/detectiontest"
)

type detectionTestBody struct {
	ID       string              `json:"id"`
	Name     string              `json:"name"` // to ask for
	State    detectiontest.State `json:"state"`
	Reported bool                `json:"reported"` // the messages are queued, so device, muted and channels hold
	Lost     bool                `json:"lost"`     // it was dropped before that, the next question tries again
	Device   string              `json:"device"`
	Muted    bool                `json:"muted"` // a real threat on the device would not be told
	Channels []testChannelBody   `json:"channels"`
}

type testChannelBody struct {
	Name  string `json:"name"`
	State string `json:"state"` // "pending", "sent" or "failed"
	Error string `json:"error"`
}

func (a api) startDetectionTest(w http.ResponseWriter, _ *http.Request) error {
	t := a.Detection.Start()
	httpx.WriteJSON(w, http.StatusCreated, detectionTestBody{
		ID: t.ID, Name: t.Name, State: t.State, Channels: []testChannelBody{},
	})
	return nil
}

func (a api) detectionTest(w http.ResponseWriter, r *http.Request) error {
	t, err := a.Detection.Get(r.PathValue("id"))
	if err != nil {
		return err
	}
	b := detectionTestBody{ID: t.ID, Name: t.Name, State: t.State, Channels: []testChannelBody{}}
	if t.Report != nil && t.Report.Lost {
		b.Lost = true
	} else if t.Report != nil {
		ds, err := a.Incidents.TestDeliveries(r.Context(), t.Report.At)
		if err != nil {
			return err
		}
		b.Reported, b.Device, b.Muted = true, t.Report.Device, t.Report.Muted
		for _, d := range ds {
			b.Channels = append(b.Channels, testChannelBody{Name: d.Channel, State: d.State, Error: d.Error})
		}
	}
	return ok(w, b)
}

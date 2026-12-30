package httpapi

import (
	"net/http"
	"slices"
	"testing"

	"github.com/trick77/homeguard/internal/detectiontest"
)

func TestDetectionTest(t *testing.T) {
	f := signedIn(t)
	b := parse[detectionTestBody](t, f.call("POST", "detection-test", "", http.StatusCreated))
	path := "detection-test/" + b.ID
	if got := get[detectionTestBody](f, path); got.Name == "" || got.State != detectiontest.Waiting || got.Reported ||
		got.Channels == nil {
		t.Errorf("test = %+v", got)
	}

	f.detection.Reported(b.Name, detectiontest.Report{Lost: true})
	if got := get[detectionTestBody](f, path); !got.Lost || got.Reported {
		t.Errorf("lost: %+v", got)
	}

	f.exec(`INSERT INTO channel (id, name, url_enc, enabled) VALUES (1, 'phone', x'00', 1), (2, 'mail', x'00', 1)`)
	f.exec(`INSERT INTO delivery (kind, channel_id, title, body, state, created_at, next_at, error) VALUES
		('test', 1, '', '', 'sent', ?1, 0, ''), ('test', 2, '', '', 'failed', ?1, 0, 'no route'),
		('test', 2, '', '', 'sent', ?1 - 1, 0, '')`, t0.UnixMilli())
	f.detection.Reported(b.Name, detectiontest.Report{At: t0, Device: "laptop", Muted: true})
	got := get[detectionTestBody](f, path)
	want := []testChannelBody{{Name: "phone", State: "sent"}, {Name: "mail", State: "failed", Error: "no route"}}
	if !got.Reported || got.Device != "laptop" || !got.Muted || !slices.Equal(got.Channels, want) {
		t.Errorf("test = %+v", got)
	}
}

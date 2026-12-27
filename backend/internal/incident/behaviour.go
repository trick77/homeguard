package incident

import (
	"context"
	"database/sql"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

// OpenBehaviour counts on the open behaviour incident of a device, or opens one, and queues the notification under the
// same rules as a threat's, only that a new incident is always told, however recent the last one was. title and body
// are sent as they are: what a device or a stranger chose in them has to be plain text already. An unknown device is
// ErrNotFound. queued is false when no message goes out: the device is muted or was told of lately, or no channel is on.
func (t *Tracker) OpenBehaviour(ctx context.Context, deviceID int64, title, body string, at time.Time) (id int64, queued bool, err error) {
	now := t.opt.Now()
	if at.IsZero() {
		at = now
	}
	var deliveries int64
	err = t.tx(ctx, "track behaviour incident", func(tx *sql.Tx) error {
		var err error
		id, deliveries, err = trackHit(ctx, tx, hit{
			deviceID: deviceID, kind: store.IncidentKindBehaviour, indicator: store.BehaviourIndicator, at: at,
		}, now, func(string) (string, string) { return title, body })
		return err
	})
	if err != nil {
		return 0, false, err
	}
	if deliveries > 0 {
		t.wakeDelivery()
	}
	return id, deliveries > 0, nil
}

// Digest queues a message that belongs to no incident and returns to how many channels, 0 when none is enabled.
func (t *Tracker) Digest(ctx context.Context, title, body string) (int, error) {
	var queued int64
	err := t.tx(ctx, "queue digest", func(tx *sql.Tx) error {
		var err error
		queued, err = queueDeliveries(ctx, tx, store.DeliveryDigest, nil, title, body, t.opt.Now())
		return err
	})
	if err != nil {
		return 0, err
	}
	if queued > 0 {
		t.wakeDelivery()
	}
	return int(queued), nil
}

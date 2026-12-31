package incident

import (
	"context"
	"database/sql"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

// OpenBehaviour is OpenBehaviourTx in a transaction of its own. It wakes the delivery loop itself.
func (t *Tracker) OpenBehaviour(ctx context.Context, deviceID int64, title, body string, at time.Time) (id int64, queued bool, err error) {
	err = t.tx(ctx, "track behaviour incident", func(tx *sql.Tx) error {
		var err error
		id, queued, err = t.OpenBehaviourTx(ctx, tx, deviceID, title, body, at)
		return err
	})
	if err != nil {
		return 0, false, err
	}
	if queued {
		t.Wake()
	}
	return id, queued, nil
}

// OpenBehaviourTx counts on the open behaviour incident of a device, or opens one, and queues the notification under
// the same rules as a threat's, only that a new incident is always told, however recent the last one was, and that it
// is never held for the device's window. title and
// body are sent as they are: what a device or a stranger chose in them has to be plain text already. An unknown device
// is ErrNotFound. queued is false when no message goes out: the device is muted or was told of lately, or no channel
// is on.
//
// All of it happens in the caller's tx: after an error the caller rolls back, after the commit it calls Wake if queued.
func (t *Tracker) OpenBehaviourTx(ctx context.Context, tx *sql.Tx, deviceID int64, title, body string, at time.Time) (id int64, queued bool, err error) {
	now := t.opt.Now()
	if at.IsZero() {
		at = now
	}
	id, deliveries, err := trackHit(ctx, tx, hit{
		deviceID: deviceID, kind: store.IncidentKindBehaviour, indicator: store.BehaviourIndicator, at: at,
	}, now, func(string, string) (string, string) { return title, body })
	if err != nil {
		return 0, false, err
	}
	return id, deliveries > 0, nil
}

// Digest is DigestTx in a transaction of its own. It wakes the delivery loop itself.
func (t *Tracker) Digest(ctx context.Context, title, body string) (int, error) {
	var queued int
	err := t.tx(ctx, "queue digest", func(tx *sql.Tx) error {
		var err error
		queued, err = t.DigestTx(ctx, tx, title, body)
		return err
	})
	if err != nil {
		return 0, err
	}
	if queued > 0 {
		t.Wake()
	}
	return queued, nil
}

// DigestTx queues a message that belongs to no incident and returns to how many channels, 0 when none is enabled. It
// happens in the caller's tx, as with OpenBehaviourTx.
func (t *Tracker) DigestTx(ctx context.Context, tx *sql.Tx, title, body string) (queued int, err error) {
	n, err := queueDeliveries(ctx, tx, store.DeliveryDigest, nil, title, body, t.opt.Now())
	return int(n), err
}

// Wake tells the delivery loop that there is something new. Call it after the commit: before it, the loop would not
// see the message yet. Without it the message still goes out, up to pollInterval later: the loop never waits longer
// before it looks at the database again.
func (t *Tracker) Wake() { t.wakeDelivery() }

// SetExplanation stores what a behaviour incident could mean, over an earlier text. An unknown incident is ErrNotFound,
// and so is one about a listed name: it needs no explanation.
func (t *Tracker) SetExplanation(ctx context.Context, incidentID int64, text string) error {
	return t.tx(ctx, "explain incident", func(tx *sql.Tx) error {
		return affected(tx.ExecContext(ctx, `UPDATE incident SET explanation = ? WHERE id = ? AND kind = ?`,
			text, incidentID, store.IncidentKindBehaviour))
	})
}

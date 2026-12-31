package incident

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/trick77/homeguard/internal/detectiontest"
	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/store"
)

// keepTests is how long the messages of detection tests stay: until nobody looks at a test any more.
const keepTests = 24 * time.Hour

// handleTest queues the message about a detection test and tells Options.Tested. It goes out although the device is muted
// or had one lately, and does not count as one: the owner waits for it, and a threat must not wait because of it.
func (t *Tracker) handleTest(ctx context.Context, e event.Event, deviceID int64, at, now time.Time) error {
	r := detectiontest.Report{At: now}
	var queued int64
	err := t.tx(ctx, "track detection test", func(tx *sql.Tx) error {
		var (
			name, addr string
			muted      sql.NullInt64
		)
		err := tx.QueryRowContext(ctx, `SELECT `+store.DeviceLabel+`, muted_until, `+store.DeviceAddr+` FROM device d WHERE id = ?`, deviceID).
			Scan(&name, &muted, &addr)
		if err != nil {
			return err
		}
		r.Device, r.Muted = deviceText(name, cmp.Or(addr, e.Client.String())), muted.Int64 > now.UnixMilli()
		if _, err := tx.ExecContext(ctx, `DELETE FROM delivery WHERE kind = ? AND created_at < ?`,
			store.DeliveryTest, now.Add(-keepTests).UnixMilli()); err != nil {
			return err
		}
		title, body := testMessage(r.Device, at, e.Passed == event.ThreatBlocked)
		queued, err = queueDeliveries(ctx, tx, store.DeliveryTest, nil, title, body, now)
		return err
	})
	if err != nil {
		return err
	}
	if queued > 0 {
		t.wakeDelivery()
	}
	if t.opt.Tested != nil {
		t.opt.Tested(e.Name, r)
	}
	return nil
}

// lostTest tells Options.Tested that e, dropped like a threat would have been, gets no message, if it is a test's.
func (t *Tracker) lostTest(e event.Event) {
	if e.Test && t.opt.Tested != nil {
		t.opt.Tested(e.Name, detectiontest.Report{Lost: true})
	}
}

func testMessage(device string, at time.Time, passed bool) (title, body string) {
	became := "recognised, blocked and reported"
	if passed {
		became = "recognised and reported, but not blocked: blocking was paused"
	}
	return "Detection test on " + device, fmt.Sprintf(
		"This is a test, nothing is wrong. %s asked for a test name at %s. It was treated as a threat: %s.",
		device, at.Local().Format(timeFormat), became)
}

// TestDeliveries returns the messages of the detection test reported at a time.
func (t *Tracker) TestDeliveries(ctx context.Context, at time.Time) ([]TestDelivery, error) {
	rows, err := t.opt.DB.QueryContext(ctx, `SELECT c.name, d.state, d.error FROM delivery d
		JOIN channel c ON c.id = d.channel_id WHERE d.kind = ? AND d.created_at = ? ORDER BY c.id`,
		store.DeliveryTest, at.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("read a detection test's messages: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ds []TestDelivery
	for rows.Next() {
		var d TestDelivery
		if err := rows.Scan(&d.Channel, &d.State, &d.Error); err != nil {
			return nil, fmt.Errorf("read a detection test's messages: %w", err)
		}
		ds = append(ds, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read a detection test's messages: %w", err)
	}
	return ds, nil
}

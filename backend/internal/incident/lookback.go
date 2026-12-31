package incident

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/store"
)

// maxEarlierNames is how many names one message about earlier lookups lists.
const maxEarlierNames = 10

// Earlier is a name a device asked for before a threat list knew it.
type Earlier struct {
	Indicator string // the rule that lists the name now
	Name      string // the one the device asked for
	ListID    int64
	AskedAt   time.Time // the last time
}

// OpenEarlier opens an incident for each of finds and queues one notification about all it opened, none for a muted
// device. They are held for flushHeld like any further names when the device had a message lately. One whose indicator ever had an incident on the device is skipped: a find the owner resolved never comes
// back. Finds with the same indicator are one incident, the latest of them. An unknown device is no error: it may have
// been removed since it asked.
func (t *Tracker) OpenEarlier(ctx context.Context, deviceID int64, finds []Earlier) (opened int, err error) {
	finds = latestEarlier(finds)
	if len(finds) == 0 {
		return 0, nil
	}
	now := t.opt.Now()
	var queued int64
	err = t.tx(ctx, "open incidents for earlier lookups", func(tx *sql.Tx) error {
		var (
			name, ip    string
			muted, last sql.NullInt64
			waiting     bool
		)
		err := tx.QueryRowContext(ctx, `SELECT `+store.DeviceLabel+`, coalesce((SELECT ip FROM device_addr WHERE device_id = d.id
			ORDER BY last_seen DESC, ip LIMIT 1), ''), muted_until, threat_notified_at,
			EXISTS (SELECT 1 FROM incident WHERE device_id = d.id AND state = 'open' AND held = 1)
			FROM device d WHERE id = ?`, deviceID).
			Scan(&name, &ip, &muted, &last, &waiting)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		ids, told, err := insertEarlier(ctx, tx, deviceID, finds, now)
		if err != nil {
			return err
		}
		opened = len(ids)
		if opened == 0 || muted.Valid && muted.Int64 > now.UnixMilli() {
			return nil
		}
		if holds(last, waiting, now) {
			for _, id := range ids {
				if err := hold(ctx, tx, id); err != nil {
					return err
				}
			}
			return nil
		}
		title, body := earlierMessage(deviceText(name, ip), told)
		// A delivery belongs to one incident, here the one asked for last.
		queued, err = queueDeliveries(ctx, tx, store.DeliveryIncident, ids[0], title, body, now)
		if err != nil || queued == 0 {
			return err
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE incident SET notified_at = ?1, notified_passed = 0,
				notified_with = nullif(?2, id) WHERE id = ?3`, now.UnixMilli(), ids[0], id); err != nil {
				return err
			}
		}
		return stampDevice(ctx, tx, deviceID, now, false)
	})
	if err != nil {
		return 0, err
	}
	if queued > 0 {
		t.wakeDelivery()
	}
	return opened, nil
}

// latestEarlier is the latest find of each indicator, latest first.
func latestEarlier(finds []Earlier) []Earlier {
	finds = slices.Clone(finds)
	slices.SortStableFunc(finds, func(a, b Earlier) int { return b.AskedAt.Compare(a.AskedAt) })
	seen := make(map[string]bool, len(finds))
	return slices.DeleteFunc(finds, func(f Earlier) bool {
		again := seen[f.Indicator]
		seen[f.Indicator] = true
		return again
	})
}

// insertEarlier returns the new incidents and what each is about.
func insertEarlier(ctx context.Context, tx *sql.Tx, deviceID int64, finds []Earlier, now time.Time) (ids []int64, told []Earlier, err error) {
	for _, f := range finds {
		var id int64
		// Seen first now, not when it was asked for: the weekly summary counts it in the week it was found.
		err := tx.QueryRowContext(ctx, `INSERT INTO incident
			(device_id, kind, indicator, list_id, class, state, count, first_seen, last_seen, origin, asked_at)
			SELECT ?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?7, ?8, ?9
			WHERE NOT EXISTS (SELECT 1 FROM incident WHERE device_id = ?1 AND indicator = ?3)
			RETURNING id`,
			deviceID, store.IncidentKindList, f.Indicator, sql.NullInt64{Int64: f.ListID, Valid: f.ListID != 0},
			store.ClassThreat, store.IncidentOpen, now.UnixMilli(), store.IncidentOriginLookback, f.AskedAt.UnixMilli()).
			Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		ids, told = append(ids, id), append(told, f)
	}
	return ids, told, nil
}

// earlierMessage lists finds, which are sorted. device is plain text already.
func earlierMessage(device string, finds []Earlier) (title, body string) {
	var b strings.Builder
	fmt.Fprintf(&b, "%s asked for these names before a threat list knew them. They were not blocked then.\n", device)
	for _, f := range finds[:min(len(finds), maxEarlierNames)] {
		// The asked name is the attacker's.
		fmt.Fprintf(&b, "%s (last on %s)\n", notify.Plain(f.Name, maxNameText), f.AskedAt.Local().Format(timeFormat))
	}
	if more := len(finds) - maxEarlierNames; more > 0 {
		fmt.Fprintf(&b, "and %d more\n", more)
	}
	return "Earlier lookups now on a threat list: " + device, strings.TrimSuffix(b.String(), "\n")
}

package device

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/trick77/ship/kit/logging"
)

const (
	pruneEvery = time.Hour
	pruneChunk = 100
	// profileAge is how long the behaviour engine keeps a device's profile: until then a laptop back from a long holiday
	// must not begin to learn again.
	profileAge = 90 * 24 * time.Hour
)

// coldSQL is a device, d, that has not asked since ?2 and that nothing would be lost with at ?3. An incident stays for
// ever, and a signal until the engine deletes it, so their device does. So does whatever the owner decided on. One that
// was restored and has never asked has last_seen 0. Several addresses without a MAC are one device only because the
// owner merged them.
const coldSQL = `d.last_seen > 0 AND d.last_seen < ?2 AND d.name_owner = 0 AND d.policy_id IS NULL
	AND coalesce(d.muted_until, 0) <= ?3 AND d.frozen_at IS NULL AND d.banned_at IS NULL AND d.same_as_off = 0
	AND NOT EXISTS (SELECT 1 FROM incident i WHERE i.device_id = d.id)
	AND NOT EXISTS (SELECT 1 FROM signal s WHERE s.device_id = d.id)
	AND NOT EXISTS (SELECT 1 FROM normal n WHERE n.device_id = d.id AND n.source = 'owner')
	AND NOT EXISTS (SELECT 1 FROM device_mac m WHERE m.device_id = d.id AND m.joined = 'owner')
	AND (EXISTS (SELECT 1 FROM device_mac m WHERE m.device_id = d.id)
		OR (SELECT count(*) FROM device_addr a WHERE a.device_id = d.id) < 2)`

// removeColdSQL deletes the device ?1 if it is a cold one.
const removeColdSQL = `DELETE FROM device AS d WHERE d.id = ?1 AND ` + coldSQL

// SetKeep sets how long the query log and the history are kept, whichever is longer: a device stays at least as long,
// or what is left of them would be nobody's.
func (d *Devices) SetKeep(keep time.Duration) { d.keep.Store(int64(max(keep, profileAge))) }

// RunPrune deletes the devices gone cold until ctx ends. Not at once: after a long time switched off, all of them look
// cold until they ask.
func (d *Devices) RunPrune(ctx context.Context) {
	tick := time.NewTicker(pruneEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if err := d.prune(ctx, time.Now()); err != nil && ctx.Err() == nil {
			d.opt.Log.Warn("deleting devices that no longer ask failed", logging.Err(err))
		}
	}
}

func (d *Devices) prune(ctx context.Context, now time.Time) error {
	before := now.Add(-time.Duration(d.keep.Load())).UnixMilli()
	ids, err := d.cold(ctx, before, now.UnixMilli())
	if err != nil {
		return fmt.Errorf("read the devices that no longer ask: %w", err)
	}
	for _, id := range ids {
		// Checked again as it goes: it may have asked, or raised a signal.
		err := d.removeBy(ctx, id, removeColdSQL, before, now.UnixMilli())
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}

// cold returns some of the devices gone cold; the next round takes the rest.
func (d *Devices) cold(ctx context.Context, before, now int64) ([]int64, error) {
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT d.id FROM device d WHERE `+coldSQL+` ORDER BY d.last_seen LIMIT ?1`,
		pruneChunk, before, now)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

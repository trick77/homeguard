package incident

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/detectiontest"
	"github.com/trick77/homeguard/internal/store"
)

const (
	sendTimeout  = 45 * time.Second
	firstBackoff = time.Minute
	maxBackoff   = time.Hour
	giveUpAfter  = 24 * time.Hour
	// pollInterval bounds the wait for the next delivery, also after an error or a jump of the clock.
	pollInterval = time.Minute
	maxErrorText = 300 // runes of a service's answer worth keeping
)

// outcome is what became of a delivery's send.
type outcome struct {
	d   delivery
	err error
	at  time.Time
}

// queueDeliveries adds one pending delivery per enabled channel and returns how many. incidentID nil is none.
func queueDeliveries(ctx context.Context, tx *sql.Tx, kind string, incidentID any, title, body string, now time.Time) (int64, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO delivery (incident_id, kind, channel_id, title, body, state, created_at, next_at)
		SELECT ?1, ?2, id, ?3, ?4, ?5, ?6, ?6 FROM channel WHERE enabled = 1`,
		incidentID, kind, title, body, store.DeliveryPending, now.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (t *Tracker) wakeDelivery() {
	select {
	case t.wake <- struct{}{}:
	default: // the loop has not seen the last one yet
	}
}

// deliverLoop runs beside the event handling: a channel that takes its 45 s must not fill the event queue.
func (t *Tracker) deliverLoop(ctx context.Context) {
	for {
		sent, err := t.deliverNext(ctx, t.opt.Now())
		if ctx.Err() != nil {
			return
		}
		if sent && err == nil {
			continue
		}
		wait := pollInterval
		if err == nil {
			wait, err = t.untilNext(ctx, t.opt.Now())
		}
		if err != nil {
			t.opt.Log.Error("delivering notifications failed", logging.Err(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.wake:
		case <-time.After(wait):
		}
	}
}

// untilNext is the wait until the next delivery is due, at most pollInterval.
func (t *Tracker) untilNext(ctx context.Context, now time.Time) (time.Duration, error) {
	var next sql.NullInt64
	err := t.opt.DB.QueryRowContext(ctx, `SELECT min(next_at) FROM delivery WHERE state = ?`, store.DeliveryPending).Scan(&next)
	if err != nil {
		return pollInterval, fmt.Errorf("read next delivery: %w", err)
	}
	if !next.Valid {
		return pollInterval, nil
	}
	return min(max(time.UnixMilli(next.Int64).Sub(now), 0), pollInterval), nil
}

// deliverNext sends the next due delivery and reports whether there was one. Only one goroutine may call it.
func (t *Tracker) deliverNext(ctx context.Context, now time.Time) (bool, error) {
	// A message that went out but could not be noted as sent would go out again, so nothing else is sent before that.
	if err := t.saveOutcome(ctx); err != nil {
		return false, err
	}
	var d delivery
	// The fewest attempts first: retries to a dead channel must not hold up a new message to a good one.
	err := t.opt.DB.QueryRowContext(ctx, `SELECT d.id, d.channel_id, d.kind, d.title, d.body, d.attempts, d.created_at, c.url_enc
		FROM delivery d JOIN channel c ON c.id = d.channel_id
		WHERE d.state = ? AND d.next_at <= ? ORDER BY d.attempts, d.next_at, d.id LIMIT 1`,
		store.DeliveryPending, now.UnixMilli()).
		Scan(&d.id, &d.channelID, &d.kind, &d.title, &d.body, &d.attempts, &d.created, &d.enc)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read due delivery: %w", err)
	}
	if d.kind == store.DeliveryTest && now.Sub(time.UnixMilli(d.created)) >= detectiontest.Keep {
		// Left over from before a restart: by now it would only puzzle.
		if _, err := t.opt.DB.ExecContext(ctx, `UPDATE delivery SET state = ?, error = 'not sent in time'
			WHERE id = ? AND channel_id = ? AND created_at = ?`, store.DeliveryFailed, d.id, d.channelID, d.created); err != nil {
			return false, fmt.Errorf("give up a detection test's message: %w", err)
		}
		return true, nil
	}
	severity := notify.High
	if d.kind == store.DeliveryStaleList || d.kind == store.DeliveryDigest {
		severity = notify.Normal
	}
	err = t.send(ctx, d.enc, notify.Message{Title: d.title, Body: d.body, Severity: severity})
	if err != nil && ctx.Err() != nil {
		return false, ctx.Err() // a shutdown is not the channel's failure: the next start sends it
	}
	if err != nil {
		t.opt.Log.Warn("notification not delivered", "channel", d.channelID, "attempt", d.attempts+1, logging.Err(err))
	}
	t.unsaved = &outcome{d: d, err: err, at: now}
	return true, t.saveOutcome(ctx)
}

// saveOutcome writes the last send's outcome, if it is not written yet.
func (t *Tracker) saveOutcome(ctx context.Context) error {
	if t.unsaved == nil {
		return nil
	}
	ctx = context.WithoutCancel(ctx) // the message is out, a shutdown must not make it go out twice
	o := *t.unsaved
	d, at := o.d, o.at.UnixMilli()
	err := t.tx(ctx, "save delivery", func(tx *sql.Tx) error {
		var err error
		if o.err == nil {
			_, err = tx.ExecContext(ctx, `UPDATE delivery SET state = ?, attempts = attempts + 1, sent_at = ?, error = ''
				WHERE id = ? AND channel_id = ? AND created_at = ?`,
				store.DeliverySent, at, d.id, d.channelID, d.created)
		} else {
			state := store.DeliveryPending
			// Whoever tests waits for the result.
			if d.kind == store.DeliveryTest || o.at.Sub(time.UnixMilli(d.created)) >= giveUpAfter {
				state = store.DeliveryFailed
			}
			// Only a pending one: the channel may have been switched off during the send.
			_, err = tx.ExecContext(ctx, `UPDATE delivery SET state = ?, attempts = attempts + 1, error = ?, next_at = ?
				WHERE id = ? AND channel_id = ? AND created_at = ? AND state = ?`,
				state, o.err.Error(), o.at.Add(backoff(d.attempts+1)).UnixMilli(),
				d.id, d.channelID, d.created, store.DeliveryPending)
		}
		if err != nil {
			return err
		}
		return stampChannel(ctx, tx, d.channelID, d.enc, o.err, o.at)
	})
	if err == nil {
		t.unsaved = nil
	}
	return err
}

// backoff is the wait after the given number of failed attempts.
func backoff(attempts int) time.Duration {
	d := firstBackoff
	for i := 1; i < attempts && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}

// send sends m to the channel with the encrypted URL enc. Its error is one short line without the URL's credentials.
func (t *Tracker) send(ctx context.Context, enc []byte, m notify.Message) error {
	target, err := t.openURL(enc)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	if err := t.opt.Send(ctx, target, m); err != nil {
		// Never wrapped: the original would still carry what is cut here.
		return errors.New(scrub(err.Error(), target))
	}
	return nil
}

// sendNotify is the default of Options.Send.
func sendNotify(ctx context.Context, target string, m notify.Message) error {
	c, err := notify.NewChannels([]string{target})
	if err != nil {
		return err
	}
	results, _ := c.DeliverMessage(ctx, m)
	return results[0].Err
}

// scrub removes target and the parts of it that may be secret from an error text. notify does so already, but leaves
// parts under 6 bytes, which an ntfy topic can be, and Options.Send may be something else.
func scrub(text, target string) string {
	secrets := []string{target}
	if u, err := url.Parse(target); err == nil {
		if u.User != nil {
			pass, _ := u.User.Password()
			secrets = append(secrets, u.User.String(), pass, u.User.Username())
		}
		secrets = append(secrets, strings.Split(u.EscapedPath(), "/")...)
		secrets = append(secrets, strings.Split(u.Path, "/")...)
		for _, vs := range u.Query() {
			secrets = append(secrets, vs...)
		}
	}
	// Longest first, or cutting a part out of a longer one leaves the rest of it.
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, s := range secrets {
		if len(s) >= 3 { // shorter ones protect nothing and would mangle every word
			text = strings.ReplaceAll(text, s, "***")
		}
	}
	text = strings.Join(strings.Fields(text), " ")
	if r := []rune(text); len(r) > maxErrorText {
		text = string(r[:maxErrorText]) + "…"
	}
	return text
}

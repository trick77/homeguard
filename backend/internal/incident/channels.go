package incident

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/trick77/toolkit/notify"

	"github.com/trick77/homeguard/internal/store"
)

// Values of Channel.LastResult, "" before the first message.
const (
	resultOK     = "ok"
	resultFailed = "failed"
)

var (
	// ErrInvalidChannel wraps what is wrong with a new channel's name or URL. The text is safe to show.
	ErrInvalidChannel = errors.New("invalid channel")
	// ErrNameTaken is a new channel under the name of another.
	ErrNameTaken = errors.New("a channel of this name exists")
)

// Channel is one place notifications go to. Its URL holds credentials and never leaves the package.
type Channel struct {
	ID         int64
	Name       string
	Service    string // the URL's scheme, "" when the URL cannot be decrypted
	Enabled    bool
	LastResult string // "ok", "failed", or "" before the first message
	LastError  string
	LastAt     time.Time // zero before the first message
}

// Channels returns all channels by name. One whose URL cannot be decrypted is listed too, so it can be deleted.
func (t *Tracker) Channels(ctx context.Context) ([]Channel, error) {
	rows, err := t.opt.DB.QueryContext(ctx,
		`SELECT id, name, url_enc, enabled, last_result, last_error, last_at FROM channel ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("read channels: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Channel{}
	for rows.Next() {
		var (
			c   Channel
			enc []byte
			at  sql.NullInt64
		)
		if err := rows.Scan(&c.ID, &c.Name, &enc, &c.Enabled, &c.LastResult, &c.LastError, &at); err != nil {
			return nil, fmt.Errorf("read channels: %w", err)
		}
		if url, err := t.box.open(enc); err == nil {
			c.Service = notify.Scheme(url)
		}
		if at.Valid {
			c.LastAt = time.UnixMilli(at.Int64)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read channels: %w", err)
	}
	return out, nil
}

// AddChannel stores a new, enabled channel. Its errors never quote the URL.
func (t *Tracker) AddChannel(ctx context.Context, name, url string) (Channel, error) {
	name, url = strings.TrimSpace(name), strings.TrimSpace(url)
	if name == "" {
		return Channel{}, fmt.Errorf("%w: the name is empty", ErrInvalidChannel)
	}
	if _, err := notify.NewChannels([]string{url}); err != nil {
		if inner := errors.Unwrap(err); inner != nil {
			err = inner // without "channel 1", the position in a list the user never made
		}
		return Channel{}, fmt.Errorf("%w: %w", ErrInvalidChannel, err)
	}
	res, err := t.opt.DB.ExecContext(ctx, `INSERT INTO channel (name, url_enc) VALUES (?, ?)`, name, t.box.seal(url))
	if errors.Is(err, sqlite3.CONSTRAINT_UNIQUE) {
		return Channel{}, ErrNameTaken
	}
	if err != nil {
		return Channel{}, fmt.Errorf("add channel: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Channel{}, fmt.Errorf("add channel: %w", err)
	}
	return Channel{ID: id, Name: name, Service: notify.Scheme(url), Enabled: true}, nil
}

// SetChannelEnabled switches a channel. Switching it off drops what it still had to deliver, or switching it on again
// would send old news.
func (t *Tracker) SetChannelEnabled(ctx context.Context, id int64, on bool) error {
	return t.tx(ctx, "switch channel", func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE channel SET enabled = ? WHERE id = ?`, on, id)); err != nil {
			return err
		}
		if on {
			return nil
		}
		_, err := tx.ExecContext(ctx, `UPDATE delivery SET state = ?, error = 'channel switched off'
			WHERE channel_id = ? AND state = ?`, store.DeliveryFailed, id, store.DeliveryPending)
		return err
	})
}

// DeleteChannel removes a channel and, by the foreign key, its deliveries.
func (t *Tracker) DeleteChannel(ctx context.Context, id int64) error {
	if err := affected(t.opt.DB.ExecContext(ctx, `DELETE FROM channel WHERE id = ?`, id)); err != nil {
		return fmt.Errorf("delete channel: %w", err)
	}
	return nil
}

// TestChannel sends a test message now, to a switched off channel too, and returns why it failed.
func (t *Tracker) TestChannel(ctx context.Context, id int64) error {
	var enc []byte
	err := t.opt.DB.QueryRowContext(ctx, `SELECT url_enc FROM channel WHERE id = ?`, id).Scan(&enc)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("test channel: %w", ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("test channel: %w", err)
	}
	sendErr := t.send(ctx, enc, notify.Message{
		Title:    "Test message",
		Body:     "Notifications reach this channel.",
		Severity: notify.Normal,
	})
	// The message is out: a caller that went away must not lose its result.
	if err := stampChannel(context.WithoutCancel(ctx), t.opt.DB, id, enc, sendErr, t.opt.Now()); err != nil {
		return errors.Join(sendErr, fmt.Errorf("test channel: %w", err))
	}
	return sendErr
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// stampChannel notes what became of a message. It matches enc too: the id of a channel deleted during the send may
// belong to a new one by now.
func stampChannel(ctx context.Context, db execer, id int64, enc []byte, sendErr error, at time.Time) error {
	result, text := resultOK, ""
	if sendErr != nil {
		result, text = resultFailed, sendErr.Error()
	}
	_, err := db.ExecContext(ctx, `UPDATE channel SET last_result = ?, last_error = ?, last_at = ?
		WHERE id = ? AND url_enc = ?`, result, text, at.UnixMilli(), id, enc)
	return err
}

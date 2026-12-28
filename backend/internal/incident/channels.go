package incident

import (
	"context"
	"database/sql"
	"encoding/base64"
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

	errDecrypt = errors.New("the channel's URL cannot be decrypted: the key changed since it was stored")
)

// openURL decrypts a channel's URL.
func (t *Tracker) openURL(enc []byte) (string, error) {
	url, err := t.box.Open(enc)
	if err != nil {
		return "", errDecrypt
	}
	return url, nil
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
		if url, err := t.openURL(enc); err == nil {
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
	res, err := t.opt.DB.ExecContext(ctx, `INSERT INTO channel (name, url_enc) VALUES (?, ?)`, name, t.box.Seal(url))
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
	return t.tx(ctx, "switch channel", func(tx *sql.Tx) error { return switchChannel(ctx, tx, id, on) })
}

func switchChannel(ctx context.Context, tx *sql.Tx, id int64, on bool) error {
	if err := affected(tx.ExecContext(ctx, `UPDATE channel SET enabled = ? WHERE id = ?`, on, id)); err != nil {
		return err
	}
	if on {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE delivery SET state = ?, error = 'channel switched off'
		WHERE channel_id = ? AND state = ?`, store.DeliveryFailed, id, store.DeliveryPending)
	return err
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

// ChannelBackup is what a backup holds of a channel. Its URL is in there only as it is stored, encrypted.
type ChannelBackup struct {
	Name    string `json:"name"`
	Enabled *bool  `json:"enabled"` // a missing one must not switch off
	URLEnc  string `json:"urlEnc"`  // base64
}

// Backup reads the channels in tx, sorted by name.
func (t *Tracker) Backup(ctx context.Context, tx *sql.Tx) ([]ChannelBackup, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name, enabled, url_enc FROM channel ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("read channels: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []ChannelBackup{}
	for rows.Next() {
		var (
			name    string
			enabled bool
			enc     []byte
		)
		if err := rows.Scan(&name, &enabled, &enc); err != nil {
			return nil, fmt.Errorf("read channels: %w", err)
		}
		out = append(out, ChannelBackup{name, &enabled, base64.StdEncoding.EncodeToString(enc)})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read channels: %w", err)
	}
	return out, nil
}

// CheckedChannel is a ChannelBackup that can be restored, should its URL open.
type CheckedChannel struct {
	name    string
	enabled bool
	enc     []byte
}

// CheckBackup applies the rules a new channel's name has to follow. Its error names the entry. A URL another key
// encrypted is no fault, see RestoreTx.
func CheckBackup(bs []ChannelBackup) ([]CheckedChannel, error) {
	if bs == nil {
		return nil, fmt.Errorf("channels: %w: they are missing", ErrInvalidChannel)
	}
	out := make([]CheckedChannel, 0, len(bs))
	names := make(map[string]bool, len(bs))
	for i, b := range bs {
		c := CheckedChannel{name: strings.TrimSpace(b.Name)}
		var fault string
		enc, err := base64.StdEncoding.DecodeString(b.URLEnc)
		switch {
		case c.name == "":
			fault = "the name is empty"
		case names[c.name]:
			fault = "its name is there twice"
		case b.Enabled == nil:
			fault = "enabled is missing"
		case err != nil || len(enc) == 0:
			fault = "urlEnc is not base64"
		}
		if fault != "" {
			return nil, fmt.Errorf("channel %d %.80q: %w: %s", i+1, b.Name, ErrInvalidChannel, fault)
		}
		c.enabled, c.enc = *b.Enabled, enc
		names[c.name] = true
		out = append(out, c)
	}
	return out, nil
}

// RestoreTx replaces the channels by those of cs whose URL the current key opens, and returns the names of the others.
// A channel that has the name and the URL of a stored one is that one: it keeps what was delivered to it.
func (t *Tracker) RestoreTx(ctx context.Context, tx *sql.Tx, cs []CheckedChannel) (skipped []string, err error) {
	have, err := t.stored(ctx, tx)
	if err != nil {
		return nil, fmt.Errorf("restore channels: %w", err)
	}
	var restore []CheckedChannel
	kept := make(map[string]int64)
	for _, c := range cs {
		url, err := t.box.Open(c.enc)
		if err != nil {
			skipped = append(skipped, c.name)
			continue
		}
		restore = append(restore, c)
		if h, ok := have[c.name]; ok && h.url == url {
			kept[c.name] = h.id
		}
	}
	for name, h := range have {
		if _, ok := kept[name]; ok {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM channel WHERE id = ?`, h.id); err != nil {
			return nil, fmt.Errorf("restore channels: %w", err)
		}
	}
	for _, c := range restore {
		if id, ok := kept[c.name]; ok {
			_, err = tx.ExecContext(ctx, `UPDATE channel SET url_enc = ? WHERE id = ?`, c.enc, id)
			if err == nil {
				err = switchChannel(ctx, tx, id, c.enabled)
			}
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO channel (name, url_enc, enabled) VALUES (?, ?, ?)`,
				c.name, c.enc, c.enabled)
		}
		if err != nil {
			return nil, fmt.Errorf("restore channels: %w", err)
		}
	}
	return skipped, nil
}

type storedChannel struct {
	id  int64
	url string // "" when it cannot be decrypted
}

// stored returns the channels by name.
func (t *Tracker) stored(ctx context.Context, tx *sql.Tx) (map[string]storedChannel, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, url_enc FROM channel`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]storedChannel)
	for rows.Next() {
		var (
			id   int64
			name string
			enc  []byte
		)
		if err := rows.Scan(&id, &name, &enc); err != nil {
			return nil, err
		}
		c := storedChannel{id: id}
		if url, err := t.box.Open(enc); err == nil {
			c.url = url
		}
		out[name] = c
	}
	return out, rows.Err()
}

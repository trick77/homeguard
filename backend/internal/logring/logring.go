// Package logring keeps the process's latest log lines in memory, for the API to read.
package logring

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/trick77/ship/kit/logging"
)

const (
	// Size is how many entries the server keeps: with maxEntry about 8 MB at most.
	Size = 2000
	// maxEntry is the most an entry holds, message, keys and values together.
	maxEntry = 4 << 10
)

// Entry is one log line. It is shared with the ring: read only.
type Entry struct {
	ID      uint64 // counts up from 1 within a process
	Time    time.Time
	Level   slog.Level
	Message string
	Attrs   map[string]string // a group's as group.key
}

// Ring holds the latest entries. Safe for concurrent use.
type Ring struct {
	mu   sync.Mutex
	buf  []Entry // the entry with an ID lies at (ID-1) % len(buf)
	last uint64  // the newest entry's ID, 0 for none
}

// New returns a ring of size entries, at least one.
func New(size int) *Ring { return &Ring{buf: make([]Entry, max(size, 1))} }

func (r *Ring) add(e Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e.ID = r.last + 1
	r.buf[r.last%uint64(len(r.buf))] = e
	r.last = e.ID
}

// Filter says which entries to return; all of it has to match.
type Filter struct {
	MinLevel     slog.Level // its zero value is info
	Since, Until time.Time  // Since inclusive, Until exclusive; zero: none
	Text         string     // part of the message, a key or a value, in any case
	Before       uint64     // only IDs below; 0: none
	Limit        int        // 0: none
}

func (f Filter) match(e Entry) bool {
	return e.Level >= f.MinLevel &&
		(f.Before == 0 || e.ID < f.Before) &&
		(f.Since.IsZero() || !e.Time.Before(f.Since)) &&
		(f.Until.IsZero() || e.Time.Before(f.Until)) &&
		(f.Text == "" || e.contains(f.Text))
}

// contains reports whether lower, a lower-case text, is in e in any case.
func (e Entry) contains(lower string) bool {
	in := func(s string) bool { return strings.Contains(strings.ToLower(s), lower) }
	if in(e.Message) {
		return true
	}
	for k, v := range e.Attrs {
		if in(k) || in(v) {
			return true
		}
	}
	return false
}

// Entries returns the entries f matches, newest first, and whether there are more of them than its limit.
func (r *Ring) Entries(f Filter) (entries []Entry, more bool) {
	f.Text = strings.ToLower(f.Text)
	all := r.snapshot()
	// Every one of them: the times of lines written at once may be out of order.
	for i := len(all) - 1; i >= 0; i-- {
		if !f.match(all[i]) {
			continue
		}
		if f.Limit > 0 && len(entries) == f.Limit {
			return entries, true
		}
		entries = append(entries, all[i])
	}
	return entries, false
}

// snapshot copies the entries, oldest first. Searching their texts under the lock would hold up every log line.
func (r *Ring) snapshot() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := uint64(len(r.buf))
	if r.last <= n {
		return append([]Entry(nil), r.buf[:r.last]...)
	}
	oldest := r.last % n
	return append(append(make([]Entry, 0, n), r.buf[oldest:]...), r.buf[:oldest]...)
}

// field is an attr as text, its secrets masked.
type field struct{ key, value string }

type handler struct {
	next   slog.Handler
	ring   *Ring
	prefix string  // the open groups, each with its dot
	fields []field // from WithAttrs
}

// Wrap returns a handler that hands every record on to next and keeps it in r. What next is not enabled for is not
// kept either.
func Wrap(next slog.Handler, r *Ring) slog.Handler { return handler{next: next, ring: r} }

func (h handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.next = h.next.WithAttrs(attrs)
	h.fields = h.fields[:len(h.fields):len(h.fields)] // two loggers may grow from this one
	for _, a := range attrs {
		h.fields = appendAttr(h.fields, h.prefix, a)
	}
	return h
}

func (h handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	h.next = h.next.WithGroup(name)
	h.prefix += name + "."
	return h
}

func (h handler) Handle(ctx context.Context, rec slog.Record) error {
	h.ring.add(h.entry(ctx, rec))
	return h.next.Handle(ctx, rec)
}

func (h handler) entry(ctx context.Context, rec slog.Record) Entry {
	// In the order kit's text handler writes them, so the context's survive the cut.
	var fields []field
	for _, a := range logging.Bound(ctx) {
		fields = appendAttr(fields, "", a)
	}
	bound := len(fields)
	fields = append(fields, h.fields...)
	rec.Attrs(func(a slog.Attr) bool {
		fields = appendAttr(fields, h.prefix, a)
		return true
	})
	// Of one key the latest counts, but the context's wins over any other, as in kit.
	winner := make(map[string]int, len(fields))
	for i := bound; i < len(fields); i++ {
		winner[fields[i].key] = i
	}
	for i := range bound {
		winner[fields[i].key] = i
	}

	e := Entry{Time: rec.Time, Level: rec.Level, Attrs: make(map[string]string, len(winner))}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Message = cut(mask(rec.Message), maxEntry)
	left := maxEntry - len(e.Message)
	for i, f := range fields {
		if winner[f.key] != i || len(f.key) >= left {
			continue
		}
		v := cut(f.value, left-len(f.key))
		e.Attrs[strings.Clone(f.key)] = v
		left -= len(f.key) + len(v)
	}
	return e
}

// appendAttr appends a, a group as its members and an empty attr not at all, as slog's own handlers do.
func appendAttr(to []field, prefix string, a slog.Attr) []field {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		if a.Key != "" {
			prefix += a.Key + "."
		}
		for _, m := range v.Group() {
			to = appendAttr(to, prefix, m)
		}
		return to
	}
	if a.Equal(slog.Attr{}) {
		return to
	}
	return append(to, field{mask(prefix + a.Key), mask(text(v))})
}

func text(v slog.Value) string {
	switch v.Kind() {
	case slog.KindTime:
		return v.Time().Format(time.RFC3339Nano)
	case slog.KindAny:
		switch t := v.Any().(type) {
		case error:
			return fmt.Sprintf("%v", t) // not Error(): fmt survives a nil pointer in it
		case []byte:
			return string(t) // as numbers a secret would pass the mask
		}
	}
	return v.String()
}

// mask is Redact, spared where there is nothing to find: this runs for every log line.
func mask(s string) string {
	if !logging.MayRedact(s) {
		return s
	}
	return logging.Redact(s)
}

// cut returns at most limit bytes of s, whole runes only. A copy: part of a string keeps all of it in memory.
func cut(s string, limit int) string {
	if len(s) > limit {
		for limit > 0 && !utf8.RuneStart(s[limit]) {
			limit--
		}
		s = s[:limit]
	}
	return strings.Clone(s)
}

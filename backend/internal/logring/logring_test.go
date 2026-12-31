package logring

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/trick77/ship/kit/logging"
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// all matches every entry.
var all = Filter{MinLevel: slog.LevelDebug}

// newLogger logs into a ring of size, and as text into the buffer.
func newLogger(size int) (*slog.Logger, *Ring, *bytes.Buffer) {
	r, out := New(size), &bytes.Buffer{}
	return slog.New(Wrap(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}), r)), r, out
}

func ids(es []Entry) []uint64 {
	var out []uint64
	for _, e := range es {
		out = append(out, e.ID)
	}
	return out
}

// newest is the ring's latest entry.
func newest(t *testing.T, r *Ring) Entry {
	t.Helper()
	es, _ := r.Entries(all)
	if len(es) == 0 {
		t.Fatal("the ring is empty")
	}
	return es[0]
}

func wantAttrs(t *testing.T, r *Ring, want map[string]string) {
	t.Helper()
	if got := newest(t, r).Attrs; !maps.Equal(got, want) {
		t.Errorf("attrs = %q, want %q", got, want)
	}
}

func TestWrap_passesOnAndKeeps(t *testing.T) {
	r, wrapped, plain := New(5), &bytes.Buffer{}, &bytes.Buffer{}
	rec := slog.NewRecord(t0, slog.LevelWarn, "slow", 0)
	rec.AddAttrs(slog.Int("n", 3))
	for _, h := range []slog.Handler{Wrap(slog.NewTextHandler(wrapped, nil), r), slog.NewTextHandler(plain, nil)} {
		h = h.WithAttrs([]slog.Attr{slog.String("a", "b")}).WithGroup("g")
		if err := h.Handle(t.Context(), rec); err != nil {
			t.Fatal(err)
		}
	}
	if wrapped.String() != plain.String() {
		t.Errorf("handed on %q, want %q", wrapped, plain)
	}
	e := newest(t, r)
	if e.ID != 1 || !e.Time.Equal(t0) || e.Level != slog.LevelWarn || e.Message != "slow" {
		t.Errorf("entry = %+v", e)
	}
	wantAttrs(t, r, map[string]string{"a": "b", "g.n": "3"})
}

func TestWrap_followsNextsLevel(t *testing.T) {
	r := New(5)
	log := slog.New(Wrap(slog.NewTextHandler(&bytes.Buffer{}, nil), r))
	log.Debug("quiet")
	log.Info("loud")
	if es, _ := r.Entries(all); len(es) != 1 || es[0].Message != "loud" {
		t.Errorf("entries = %+v", es)
	}
}

type failing struct{ slog.Handler }

var errWrite = errors.New("disk full")

func (failing) Handle(context.Context, slog.Record) error { return errWrite }

func TestWrap_nextFails(t *testing.T) {
	r := New(5)
	h := Wrap(failing{slog.DiscardHandler}, r)
	if err := h.Handle(t.Context(), slog.NewRecord(time.Time{}, slog.LevelInfo, "x", 0)); !errors.Is(err, errWrite) {
		t.Errorf("err = %v", err)
	}
	if e := newest(t, r); e.Message != "x" || e.Time.IsZero() {
		t.Errorf("entry = %+v", e)
	}
}

func TestRing_dropsTheOldest(t *testing.T) {
	log, r, _ := newLogger(3)
	if es, more := r.Entries(all); len(es) != 0 || more {
		t.Errorf("empty ring = %v, %v", es, more)
	}
	for i, want := range [][]uint64{{1}, {2, 1}, {3, 2, 1}, {4, 3, 2}, {5, 4, 3}, {6, 5, 4}, {7, 6, 5}} {
		log.Info(fmt.Sprint("line ", i+1))
		es, _ := r.Entries(all)
		if !slices.Equal(ids(es), want) {
			t.Errorf("after %d lines: %v, want %v", i+1, ids(es), want)
		}
		for _, e := range es {
			if e.Message != fmt.Sprint("line ", e.ID) {
				t.Errorf("entry %d is %q", e.ID, e.Message)
			}
		}
	}
}

func size(e Entry) int {
	n := len(e.Message)
	for k, v := range e.Attrs {
		n += len(k) + len(v)
	}
	return n
}

func TestEntry_isCut(t *testing.T) {
	log, r, _ := newLogger(1)
	long := "x" + strings.Repeat("ü", maxEntry) // no limit falls between two runes by itself

	log.Info(long, "k", "v")
	if e := newest(t, r); size(e) > maxEntry || len(e.Message) < maxEntry-1 || !utf8.ValidString(e.Message) {
		t.Errorf("message of %d bytes in an entry of %d", len(e.Message), size(e))
	}

	log.InfoContext(logging.With(t.Context(), "request_id", "r1"), "short", "err", "why", "stack", long, "late", "v")
	e := newest(t, r)
	if n := size(e); n > maxEntry || n < maxEntry-1 || !utf8.ValidString(e.Attrs["stack"]) {
		t.Errorf("entry of %d bytes, stack %d", n, len(e.Attrs["stack"]))
	}
	if e.Message != "short" || e.Attrs["request_id"] != "r1" || e.Attrs["err"] != "why" {
		t.Error("the cut took what came before the long value")
	}
}

type valuer struct{}

func (valuer) LogValue() slog.Value { return slog.GroupValue(slog.String("in", "side")) }

type nilError struct{ text string }

func (e *nilError) Error() string { return e.text }

func TestAttrs_text(t *testing.T) {
	log, r, _ := newLogger(1)
	log.Info("x", "err", fmt.Errorf("open: %w", errWrite), "d", 1500*time.Millisecond, "at", t0, "raw", []byte("abc"),
		"list", []string{"a", "b"}, "v", valuer{}, "broken", error((*nilError)(nil)), slog.Attr{}, slog.Group("none"),
		slog.Group("", slog.Bool("inline", true)), slog.Group("g", slog.Group("h", slog.Int("n", 1))))
	wantAttrs(t, r, map[string]string{
		"err": "open: disk full", "d": "1.5s", "at": "2026-03-01T12:00:00Z", "raw": "abc", "list": "[a b]",
		"v.in": "side", "broken": "<nil>", "inline": "true", "g.h.n": "1",
	})
}

func TestAttrs_ofLoggers(t *testing.T) {
	log, r, _ := newLogger(1)
	base := log.With("a", 1).WithGroup("g").With("b", 2)
	left, right := base.With("side", "left"), base.WithGroup("h").With("side", "right")

	left.Info("x", "c", 3)
	wantAttrs(t, r, map[string]string{"a": "1", "g.b": "2", "g.side": "left", "g.c": "3"})
	right.Info("x", "c", 3)
	wantAttrs(t, r, map[string]string{"a": "1", "g.b": "2", "g.h.side": "right", "g.h.c": "3"})
	log.With("a", 1).Info("x", "a", 2)
	wantAttrs(t, r, map[string]string{"a": "2"})
}

func TestAttrs_ofTheContext(t *testing.T) {
	log, r, _ := newLogger(1)
	ctx := logging.With(logging.With(t.Context(), "request_id", "old"), "request_id", "r1")
	log.With("request_id", "logger").WithGroup("db").InfoContext(ctx, "x", "request_id", "own")
	wantAttrs(t, r, map[string]string{"request_id": "r1", "db.request_id": "own"})
	log.InfoContext(ctx, "x", "request_id", "call")
	wantAttrs(t, r, map[string]string{"request_id": "r1"})
}

func TestSecrets_areMasked(t *testing.T) {
	log, r, _ := newLogger(1)
	const secret = "hunter2hunter2"
	ctx := logging.With(t.Context(), "bound", "Bearer "+secret)
	log.With("url", "https://me:"+secret+"@host.example/x").InfoContext(ctx, "sent Bearer "+secret,
		"header", "Bearer "+secret, "err", errors.New("get https://me:"+secret+"@host.example: refused"),
		"raw", []byte("Bearer "+secret), slog.Group("g", "header", "bearer "+secret),
		// Cut first, the rest of the secret would no longer look like one.
		"long", strings.Repeat("x", maxEntry-600)+" Bearer "+strings.Repeat(secret, 100))
	e := newest(t, r)
	if s := fmt.Sprint(e); strings.Contains(s, secret) {
		t.Errorf("a secret got into %s", s)
	}
	if len(e.Attrs) != 7 || !strings.Contains(e.Message, logging.Redacted) {
		t.Errorf("message %q, %d attrs", e.Message, len(e.Attrs))
	}
	for k, v := range e.Attrs {
		if !strings.Contains(v, logging.Redacted) {
			t.Errorf("%s = %q", k, v)
		}
	}
}

func TestEntries_filter(t *testing.T) {
	r := New(10)
	h := Wrap(slog.DiscardHandler, r)
	for i, l := range []struct {
		level     slog.Level
		msg, k, v string
	}{
		{slog.LevelDebug, "query", "name", "a.example"},
		{slog.LevelInfo, "List LOADED", "list", "Trackers"},
		{slog.LevelWarn, "slow", "upstream", "192.0.2.1"},
		{slog.LevelError, "failed", "Reason", "list gone"},
	} {
		rec := slog.NewRecord(t0.Add(time.Duration(i+1)*time.Minute), l.level, l.msg, 0)
		rec.AddAttrs(slog.String(l.k, l.v))
		if err := h.Handle(t.Context(), rec); err != nil {
			t.Fatal(err)
		}
	}
	minute := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Minute) }
	const debug = slog.LevelDebug
	for _, c := range []struct {
		name string
		f    Filter
		want []uint64
		more bool
	}{
		{"all", all, []uint64{4, 3, 2, 1}, false},
		{"info", Filter{}, []uint64{4, 3, 2}, false},
		{"error", Filter{MinLevel: slog.LevelError}, []uint64{4}, false},
		{"since", Filter{MinLevel: debug, Since: minute(3)}, []uint64{4, 3}, false},
		{"until", Filter{MinLevel: debug, Until: minute(3)}, []uint64{2, 1}, false},
		{"window", Filter{MinLevel: debug, Since: minute(2), Until: minute(4)}, []uint64{3, 2}, false},
		{"message", Filter{MinLevel: debug, Text: "loaded"}, []uint64{2}, false},
		{"key", Filter{MinLevel: debug, Text: "REASON"}, []uint64{4}, false},
		{"value", Filter{MinLevel: debug, Text: "trackers"}, []uint64{2}, false},
		{"anywhere", Filter{MinLevel: debug, Text: "list"}, []uint64{4, 2}, false},
		{"nowhere", Filter{MinLevel: debug, Text: "nope"}, nil, false},
		{"before", Filter{MinLevel: debug, Before: 3}, []uint64{2, 1}, false},
		{"limit", Filter{MinLevel: debug, Limit: 3}, []uint64{4, 3, 2}, true},
		{"limit reached", Filter{MinLevel: debug, Limit: 4}, []uint64{4, 3, 2, 1}, false},
		{"more only if it matches", Filter{MinLevel: debug, Text: "list", Limit: 2}, []uint64{4, 2}, false},
		{"next page", Filter{MinLevel: debug, Text: "list", Limit: 1, Before: 4}, []uint64{2}, false},
	} {
		if es, more := r.Entries(c.f); !slices.Equal(ids(es), c.want) || more != c.more {
			t.Errorf("%s = %v, %v, want %v, %v", c.name, ids(es), more, c.want, c.more)
		}
	}
}

func TestRing_concurrent(t *testing.T) {
	const writers, lines, size = 8, 200, 50
	r := New(size)
	log := slog.New(Wrap(slog.NewTextHandler(&bytes.Buffer{}, nil), r))
	var wg sync.WaitGroup
	for range writers {
		own := log.With("a", 1)
		wg.Go(func() {
			for i := range lines {
				own.Info("line", "n", i)
			}
		})
		wg.Go(func() {
			for range lines {
				es, _ := r.Entries(Filter{Text: "line"})
				for i := 1; i < len(es); i++ {
					if es[i].ID != es[i-1].ID-1 {
						t.Errorf("ids = %v", ids(es))
						return
					}
				}
			}
		})
	}
	wg.Wait()
	if es, _ := r.Entries(all); len(es) != size || es[0].ID != writers*lines {
		t.Errorf("%d entries, newest %d", len(es), es[0].ID)
	}
}

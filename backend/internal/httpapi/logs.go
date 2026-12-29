package httpapi

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/homeguard/internal/logring"
)

const (
	logsPerPage    = 200 // unless the request sets a limit
	maxLogsPerPage = 1000
)

type logsBody struct {
	Logs []logBody `json:"logs"`
	Next *string   `json:"next"` // the next page's before, null at the end
}

type logBody struct {
	ID    uint64            `json:"id"`
	TS    time.Time         `json:"ts"`
	Level string            `json:"level"`
	Msg   string            `json:"msg"`
	Attrs map[string]string `json:"attrs"`
}

func (a api) logs(w http.ResponseWriter, r *http.Request) error {
	params, err := queryParams(r)
	if err != nil {
		return err
	}
	f, err := logFilter(params)
	if err != nil {
		return err
	}
	b := logsBody{Logs: []logBody{}}
	if a.Logs == nil {
		return ok(w, b)
	}
	entries, more := a.Logs.Entries(f)
	for _, e := range entries {
		b.Logs = append(b.Logs, logBody{e.ID, e.Time.UTC(), strings.ToLower(e.Level.String()), e.Message, e.Attrs})
	}
	if more {
		next := strconv.FormatUint(entries[len(entries)-1].ID, 10)
		b.Next = &next
	}
	return ok(w, b)
}

func logFilter(params url.Values) (logring.Filter, error) {
	f := logring.Filter{Text: strings.TrimSpace(params.Get("q")), Limit: logsPerPage}
	switch params.Get("level") {
	case "", "debug":
		f.MinLevel = slog.LevelDebug
	case "info":
		f.MinLevel = slog.LevelInfo
	case "warn":
		f.MinLevel = slog.LevelWarn
	case "error":
		f.MinLevel = slog.LevelError
	default:
		return f, badRequest("level is debug, info, warn or error")
	}
	for name, to := range map[string]*time.Time{"since": &f.Since, "until": &f.Until} {
		s := params.Get(name)
		if s == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return f, badRequest(name + " is not a time such as 2026-01-02T15:04:05Z")
		}
		*to = t
	}
	if s := params.Get("before"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil || n == 0 { // 0 would be no filter to the ring
			return f, badRequest("before is a number from 1")
		}
		f.Before = n
	}
	if s := params.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxLogsPerPage {
			return f, badRequest(fmt.Sprintf("limit is a number from 1 to %d", maxLogsPerPage))
		}
		f.Limit = n
	}
	return f, nil
}

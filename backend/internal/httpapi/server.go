// Package httpapi is the server's HTTP surface: the JSON API under /api/v1, kit's probes, and the embedded UI on
// every other path.
package httpapi

import (
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/web"
)

// csp allows what the built UI loads: its own files, data: images and inline styles.
const csp = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
	"frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// Options is what the API reports on.
type Options struct {
	Log       *slog.Logger
	Dist      fs.FS // the built UI
	StartedAt time.Time
	Stats     func() dnsproxy.Stats
	Filter    *filter.Filter
}

// New returns the server's root handler. The access log is outermost, so a panic's line and its 500 carry the
// request id; the security headers sit outside Recover, so a 500 keeps them too.
func New(o Options) http.Handler {
	mux := http.NewServeMux()
	httpx.Health(mux, o.Log)
	mux.HandleFunc("GET /api/v1/status", o.status)
	mux.HandleFunc("GET /api/v1/lookup", o.lookup)
	mux.Handle("/", web.Handler(o.Dist))
	return httpx.Chain(mux,
		// The UI polls the status: at info that alone would fill the log.
		httpx.AccessLog(o.Log, httpx.AccessLogOptions{RoutineLevel: slog.LevelDebug}),
		httpx.SecurityHeaders(csp),
		httpx.CrossOrigin,
		httpx.Recover(o.Log),
	)
}

type statusBody struct {
	Version   string     `json:"version"`
	StartedAt time.Time  `json:"startedAt"`
	Queries   uint64     `json:"queries"`
	Blocked   uint64     `json:"blocked"`
	Cached    uint64     `json:"cached"`
	Failed    uint64     `json:"failed"`
	Lists     []listBody `json:"lists"`
}

type listBody struct {
	URL       string     `json:"url"`
	Rules     int        `json:"rules"`
	Skipped   int        `json:"skipped"`
	UpdatedAt *time.Time `json:"updatedAt"` // null: never loaded
	Error     string     `json:"error"`
}

func (o Options) status(w http.ResponseWriter, _ *http.Request) {
	st := o.Stats()
	b := statusBody{
		Version: version.String(), StartedAt: o.StartedAt,
		Queries: st.Queries, Blocked: st.Blocked, Cached: st.Cached, Failed: st.Failed,
		Lists: []listBody{},
	}
	for _, l := range o.Filter.Lists() {
		lb := listBody{URL: l.URL, Rules: l.Rules, Skipped: l.Skipped, Error: l.Error}
		if !l.UpdatedAt.IsZero() {
			lb.UpdatedAt = &l.UpdatedAt
		}
		b.Lists = append(b.Lists, lb)
	}
	httpx.WriteJSON(w, http.StatusOK, b)
}

type lookupBody struct {
	Domain  string `json:"domain"`
	Blocked bool   `json:"blocked"`
	Rule    string `json:"rule"`
	Source  string `json:"source"`
}

func (o Options) lookup(w http.ResponseWriter, r *http.Request) {
	d := filter.Normalize(r.URL.Query().Get("domain"))
	if !filter.ValidName(d) {
		httpx.WriteError(w, http.StatusBadRequest, "not a domain")
		return
	}
	v := o.Filter.Match(d)
	httpx.WriteJSON(w, http.StatusOK, lookupBody{Domain: d, Blocked: v.Blocked, Rule: v.Rule, Source: v.Source})
}

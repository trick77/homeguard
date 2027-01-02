// Package httpapi is the server's HTTP surface: the JSON API under /api/v1, kit's probes, and the embedded UI on
// every other path.
package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/homeguard/internal/addrinfo"
	"github.com/trick77/homeguard/internal/asnet"
	"github.com/trick77/homeguard/internal/authn"
	"github.com/trick77/homeguard/internal/backup"
	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/detectiontest"
	"github.com/trick77/homeguard/internal/device"
	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/identify"
	"github.com/trick77/homeguard/internal/incident"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/llm"
	"github.com/trick77/homeguard/internal/logring"
	"github.com/trick77/homeguard/internal/ownaddr"
	"github.com/trick77/homeguard/internal/redirect"
	"github.com/trick77/homeguard/internal/silent"
	"github.com/trick77/homeguard/internal/update"
	"github.com/trick77/homeguard/web"
)

// csp allows what the built UI loads: its own files, data: images and inline styles.
const csp = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
	"frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

const (
	maxBody = 16 << 10
	// maxListBody is for a pasted list of 2 MiB and its escaped line breaks. Above it 413, not lists' own message.
	maxListBody = 5 << 20
	// maxBackupBody is 40 MiB, for a backup with some 16 full pasted lists. A restore holds it in memory.
	maxBackupBody = 8 * maxListBody
)

// Options is what the API reports on and changes.
type Options struct {
	Log       *slog.Logger
	Logs      *logring.Ring // what Log and the others wrote; nil: nothing to show
	Dist      fs.FS         // the built UI
	DB        *sql.DB
	Auth      *authn.Auth
	Filter    *filter.Filter
	Lists     *lists.Manager
	Devices   *device.Devices
	Silent    *silent.Watcher
	Incidents *incident.Tracker
	Behaviour *behaviour.Engine
	DNSConf   *dnsconf.Conf
	Backup    *backup.Service
	Proxy     Proxy
	DNS       func() dnsproxy.Stats
	Activity  func() dnsproxy.Activity
	// DNSSEC is dnsproxy.Prober's State: whether the upstream with this full address validates, and since when we know.
	DNSSEC func(address string) (dnsproxy.DNSSEC, time.Time)
	// Dropped is querylog.Log's: how many log entries were lost, and when the last one was.
	Dropped func() (total uint64, last time.Time)
	// SyncLog is querylog.Log's Sync: the log has what was asked so far.
	SyncLog func(ctx context.Context) error
	// Model is llm.Service's State; nil: no model is set up.
	Model    func(ctx context.Context) (llm.State, error)
	AddrInfo *addrinfo.Service
	Networks *asnet.Service
	Identify *identify.Service
	// OwnAddr is ownaddr.Checker's State.
	OwnAddr   func(ctx context.Context) (ownaddr.State, error)
	Update    *update.Checker
	Installer *update.Installer
	Redirect  *redirect.Checker
	Detection *detectiontest.Tester
	// APIAccess says whether an API token is configured (BACKEND_API_TOKEN).
	APIAccess bool
	Version   string
	StartedAt time.Time
	Now       func() time.Time // nil for time.Now
}

type api struct {
	Options
	topLists    map[time.Duration]*topLists // by what they cover, never written to
	keptFigures *keptFigures
}

// New returns the server's root handler. The access log is outermost, so a panic's line and its 500 carry the
// request id; the security headers sit outside Recover, so a 500 keeps them too.
func New(o Options) http.Handler {
	if o.Now == nil {
		o.Now = time.Now
	}
	mux := http.NewServeMux()
	httpx.Health(mux, o.Log)
	o.Auth.Routes(mux)
	// Each with a lock of its own: the overview does not wait for 30 days to be added up.
	tops := map[time.Duration]*topLists{day: {}, 7 * day: {}, 30 * day: {}}
	// One guard around all of them: a new route cannot be forgotten outside it.
	mux.Handle("/api/v1/", o.Auth.Guard(api{o, tops, &keptFigures{}}.routes()))
	mux.Handle("/", web.Handler(o.Dist))
	return httpx.Chain(mux,
		// The UI polls: at info that alone would fill the log.
		httpx.AccessLog(o.Log, httpx.AccessLogOptions{RoutineLevel: slog.LevelDebug}),
		httpx.SecurityHeaders(csp),
		httpx.CrossOrigin,
		httpx.Recover(o.Log),
	)
}

func (a api) routes() http.Handler {
	mux := http.NewServeMux()
	for pattern, h := range a.patterns() {
		if sessionOnly[pattern] {
			h = needSession(h)
		}
		mux.Handle(pattern, h)
	}
	return mux
}

// sessionOnly are the reads the API token does not get. The backup carries the encrypted channel URLs.
var sessionOnly = map[string]bool{"GET /api/v1/backup": true}

func needSession(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		if authn.ReadOnly(r.Context()) {
			httpx.WriteError(w, http.StatusForbidden, "this needs a session, the API token is not enough")
			return errAnswered
		}
		return h(w, r)
	}
}

func (a api) patterns() map[string]handler {
	return map[string]handler{
		"GET /api/v1/overview":                a.overview,
		"GET /api/v1/features":                a.features,
		"GET /api/v1/incidents":               a.incidents,
		"GET /api/v1/incidents/{id}":          a.incident,
		"POST /api/v1/incidents/{id}/resolve": a.resolveIncident,
		"POST /api/v1/incidents/{id}/allow":   a.allowIncident,
		"GET /api/v1/signals":                 a.signals,
		"POST /api/v1/signals/{id}/dismiss":   a.dismissSignal,
		"POST /api/v1/signals/{id}/normal":    a.markSignalNormal,
		"GET /api/v1/normals":                 a.normals,
		"DELETE /api/v1/normals/{id}":         a.removeNormal,
		"GET /api/v1/behaviour":               a.behaviour,
		"PUT /api/v1/behaviour":               a.setBehaviour,
		"GET /api/v1/model":                   a.model,
		"GET /api/v1/queries":                 a.queries,
		"GET /api/v1/logs":                    a.logs,
		"GET /api/v1/devices":                 a.devices,
		"GET /api/v1/devices/merge-targets":   a.mergeTargets,
		"POST /api/v1/devices/{id}/mute":      a.muteDevice,
		"PUT /api/v1/devices/{id}/policy":     a.setDevicePolicy,
		"PUT /api/v1/devices/{id}/name":       a.renameDevice,
		"POST /api/v1/devices/{id}/merge":     a.mergeDevice,
		"POST /api/v1/devices/{id}/identify":  a.identifyDevice,
		"GET /api/v1/devices/{id}/identify":   a.identified,
		"GET /api/v1/identify":                a.autoIdentify,
		"PUT /api/v1/identify":                a.setAutoIdentify,
		"DELETE /api/v1/devices/{id}/same-as": a.declineSameAs,
		"DELETE /api/v1/devices/{id}":         a.removeDevice,
		"GET /api/v1/policies":                a.policies,
		"POST /api/v1/policies":               a.addPolicy,
		"PUT /api/v1/policies/{id}":           a.changePolicy,
		"DELETE /api/v1/policies/{id}":        a.removePolicy,
		"PUT /api/v1/policies/{id}/pause":     a.pausePolicy,
		"DELETE /api/v1/policies/{id}/pause":  a.resumePolicy,
		"GET /api/v1/safesearch":              a.safeSearch,
		"GET /api/v1/services":                a.services,
		"GET /api/v1/lists":                   a.lists,
		"POST /api/v1/lists":                  a.addList,
		"PUT /api/v1/lists/{id}":              a.changeList,
		"DELETE /api/v1/lists/{id}":           a.removeList,
		"GET /api/v1/lists/{id}/content":      a.listContent,
		"POST /api/v1/lists/{id}/refresh":     a.refreshList,
		"GET /api/v1/rules":                   a.rules,
		"PUT /api/v1/rules/{domain}":          a.setRule,
		"DELETE /api/v1/rules/{domain}":       a.removeRule,
		"GET /api/v1/channels":                a.channels,
		"POST /api/v1/channels":               a.addChannel,
		"PUT /api/v1/channels/{id}":           a.switchChannel,
		"DELETE /api/v1/channels/{id}":        a.deleteChannel,
		"POST /api/v1/channels/{id}/test":     a.testChannel,
		"GET /api/v1/lookup":                  a.lookup,
		"GET /api/v1/pause":                   a.pause,
		"PUT /api/v1/pause":                   a.setPause,
		"DELETE /api/v1/pause":                a.resume,
		"GET /api/v1/dns":                     a.dns,
		"PUT /api/v1/dns":                     a.setDNS,
		"GET /api/v1/dns/cache":               a.searchCache,
		"POST /api/v1/dns/cache/clear":        a.clearCache,
		"DELETE /api/v1/dns/cache/entries":    a.removeCached,
		"GET /api/v1/statistics":              a.statistics,
		"GET /api/v1/rewrites":                a.rewrites,
		"POST /api/v1/rewrites":               a.addRewrite,
		"DELETE /api/v1/rewrites/{id}":        a.removeRewrite,
		"GET /api/v1/addrinfo":                a.addrInfo,
		"PUT /api/v1/addrinfo":                a.setAddrInfoKey,
		"DELETE /api/v1/addrinfo":             a.removeAddrInfoKey,
		"GET /api/v1/update":                  a.update,
		"PUT /api/v1/update":                  a.setUpdate,
		"POST /api/v1/update/check":           a.checkUpdate,
		"POST /api/v1/update/install":         a.installUpdate,
		"GET /api/v1/upstreams":               a.upstreams,
		"POST /api/v1/upstreams":              a.addUpstream,
		"PUT /api/v1/upstreams/order":         a.orderUpstreams,
		"DELETE /api/v1/upstreams/{id}":       a.removeUpstream,
		"GET /api/v1/dns-routes":              a.dnsRoutes,
		"POST /api/v1/dns-routes":             a.addDNSRoute,
		"PUT /api/v1/dns-routes/order":        a.orderDNSRoutes,
		"PUT /api/v1/dns-routes/{id}":         a.changeDNSRoute,
		"DELETE /api/v1/dns-routes/{id}":      a.removeDNSRoute,
		"POST /api/v1/redirect-check":         a.startRedirectCheck,
		"GET /api/v1/redirect-check/{id}":     a.redirectCheck,
		"POST /api/v1/detection-test":         a.startDetectionTest,
		"GET /api/v1/detection-test/{id}":     a.detectionTest,
		"GET /api/v1/backup":                  a.backup,
		"POST /api/v1/backup":                 a.restore,

		"PUT /api/v1/policies/{id}/lists/{list}":      a.switchPolicyList,
		"PUT /api/v1/policies/{id}/rules/{domain}":    a.setPolicyRule,
		"DELETE /api/v1/policies/{id}/rules/{domain}": a.removePolicyRule,

		"PUT /api/v1/statistics/hidden/{name}":    a.hideName,
		"DELETE /api/v1/statistics/hidden/{name}": a.showName,

		"PUT /api/v1/devices/{id}/freeze":             a.freezeDevice,
		"DELETE /api/v1/devices/{id}/freeze":          a.unfreezeDevice,
		"PUT /api/v1/devices/{id}/ban":                a.banDevice,
		"DELETE /api/v1/devices/{id}/ban":             a.unbanDevice,
		"GET /api/v1/devices/{id}/frozen":             a.frozenDomains,
		"PUT /api/v1/devices/{id}/frozen/{domain}":    a.allowFrozen,
		"DELETE /api/v1/devices/{id}/frozen/{domain}": a.removeFrozen,

		"GET /api/v1/silent-devices":                   a.silentDevices,
		"PUT /api/v1/silent-devices/{mac}/expected":    a.expectSilent,
		"DELETE /api/v1/silent-devices/{mac}/expected": a.unexpectSilent,
	}
}

// handler answers a request, or returns why it cannot.
type handler func(w http.ResponseWriter, r *http.Request) error

// badRequest is an error the caller can fix; its text is the answer.
type badRequest string

func (e badRequest) Error() string { return string(e) }

// errAnswered says that the response is written already.
var errAnswered = errors.New("answered")

// ServeHTTP maps the packages' errors to statuses.
func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	err := h(w, r)
	if err == nil || errors.Is(err, errAnswered) {
		return
	}
	if e, ok := errors.AsType[badRequest](err); ok {
		httpx.WriteError(w, http.StatusBadRequest, e.Error())
		return
	}
	if e, ok := errors.AsType[dnsproxy.CheckError](err); ok {
		httpx.WriteError(w, http.StatusBadRequest, e.Error())
		return
	}
	switch {
	case errors.Is(err, lists.ErrInvalid), errors.Is(err, incident.ErrInvalidChannel),
		errors.Is(err, behaviour.ErrInvalid), errors.Is(err, dnsconf.ErrInvalid), errors.Is(err, device.ErrUnknownPolicy),
		errors.Is(err, device.ErrInvalid), errors.Is(err, addrinfo.ErrInvalid), errors.Is(err, backup.ErrInvalid):
		httpx.WriteError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, lists.ErrNotFound), errors.Is(err, incident.ErrNotFound), errors.Is(err, behaviour.ErrNotFound),
		errors.Is(err, dnsconf.ErrNotFound), errors.Is(err, lists.ErrPolicyNotFound), errors.Is(err, device.ErrNotFound),
		errors.Is(err, lists.ErrRouteNotFound),
		errors.Is(err, redirect.ErrNotFound), errors.Is(err, detectiontest.ErrNotFound),
		errors.Is(err, silent.ErrNotFound), errors.Is(err, sql.ErrNoRows):
		httpx.WriteError(w, http.StatusNotFound, "not found")
	case errors.Is(err, update.ErrNoRelease):
		httpx.WriteError(w, http.StatusConflict, update.ErrNoRelease.Error())
	case errors.Is(err, update.ErrInstall):
		httpx.WriteError(w, http.StatusConflict, update.ErrInstall.Error())
	case errors.Is(err, update.ErrInstalling):
		httpx.WriteError(w, http.StatusConflict, update.ErrInstalling.Error())
	case errors.Is(err, lists.ErrExists):
		httpx.WriteError(w, http.StatusConflict, lists.ErrExists.Error())
	case errors.Is(err, dnsconf.ErrExists):
		httpx.WriteError(w, http.StatusConflict, dnsconf.ErrExists.Error())
	case errors.Is(err, lists.ErrCatalogue):
		httpx.WriteError(w, http.StatusConflict, lists.ErrCatalogue.Error())
	case errors.Is(err, lists.ErrPolicyExists):
		httpx.WriteError(w, http.StatusConflict, lists.ErrPolicyExists.Error())
	case errors.Is(err, lists.ErrRouteExists):
		httpx.WriteError(w, http.StatusConflict, lists.ErrRouteExists.Error())
	case errors.Is(err, lists.ErrDefaultPolicy):
		httpx.WriteError(w, http.StatusConflict, lists.ErrDefaultPolicy.Error())
	case errors.Is(err, incident.ErrNameTaken):
		httpx.WriteError(w, http.StatusConflict, incident.ErrNameTaken.Error())
	case errors.Is(err, incident.ErrNoIndicator):
		httpx.WriteError(w, http.StatusConflict, incident.ErrNoIndicator.Error())
	case errors.Is(err, identify.ErrRunning):
		httpx.WriteError(w, http.StatusConflict, identify.ErrRunning.Error())
	case errors.Is(err, device.ErrLearning):
		httpx.WriteError(w, http.StatusConflict, device.ErrLearning.Error())
	case errors.Is(err, device.ErrNoMAC):
		httpx.WriteError(w, http.StatusConflict, device.ErrNoMAC.Error())
	case errors.Is(err, device.ErrNotFrozen):
		httpx.WriteError(w, http.StatusConflict, device.ErrNotFrozen.Error())
	default:
		httpx.ServerError(w, r, err, "internal error")
	}
}

func ok(w http.ResponseWriter, body any) error {
	httpx.WriteJSON(w, http.StatusOK, body)
	return nil
}

// done answers 204 unless err.
func done(w http.ResponseWriter, err error) error {
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
	}
	return err
}

// pathID is the {id} of the path.
func pathID(r *http.Request) (int64, error) { return pathNumber(r, "id") }

// pathNumber is an id in the path; anything but a number names nothing.
func pathNumber(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil {
		return 0, sql.ErrNoRows
	}
	return id, nil
}

func decode[T any](w http.ResponseWriter, r *http.Request) (T, error) {
	return decodeUpTo[T](w, r, maxBody)
}

func decodeUpTo[T any](w http.ResponseWriter, r *http.Request, limit int64) (T, error) {
	var b T
	if !httpx.DecodeJSON(w, r, &b, limit) {
		return b, errAnswered
	}
	return b, nil
}

type enabledBody struct {
	Enabled *bool `json:"enabled"` // a missing one must not switch off
}

// decodeSwitch reads the id and the body of a PUT that switches something.
func decodeSwitch(w http.ResponseWriter, r *http.Request) (id int64, on bool, err error) {
	if id, err = pathID(r); err != nil {
		return 0, false, err
	}
	b, err := decode[enabledBody](w, r)
	if err != nil {
		return 0, false, err
	}
	if b.Enabled == nil {
		return 0, false, badRequest("enabled is missing")
	}
	return id, *b.Enabled, nil
}

// selectAll returns the rows of a query as scan reads them, never nil: the UI expects [] for none.
func selectAll[T any](
	ctx context.Context, db *sql.DB, scan func(*sql.Rows) (T, error), query string, args ...any,
) ([]T, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func fromMillis(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

// nullTime is the time of a column that may be NULL.
func nullTime(ms sql.NullInt64) *time.Time {
	if !ms.Valid {
		return nil
	}
	t := fromMillis(ms.Int64)
	return &t
}

// optional is t, or null in JSON for the zero time.
func optional(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

// listNames maps list ids to what the UI calls them. A removed list is missing: its history shows no name.
func (a api) listNames(ctx context.Context) (map[int64]string, error) {
	ls, err := a.Lists.Lists(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[int64]string, len(ls))
	for _, l := range ls {
		names[l.ID] = l.Name
	}
	return names, nil
}

package httpapi

import (
	"net/http"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/dnsproxy"
)

type upstreamEntry struct {
	ID        int64           `json:"id"`
	Address   string          `json:"address"` // shortened: the path may hold an account's key
	Encrypted bool            `json:"encrypted"`
	DNSSEC    dnsproxy.DNSSEC `json:"dnssec"`
	CheckedAt *time.Time      `json:"checkedAt"` // of dnssec, null before the first probe
}

type upstreamsBody struct {
	Upstreams []upstreamEntry `json:"upstreams"`
}

func (a api) upstreamEntry(u dnsconf.Upstream) upstreamEntry {
	state, at := a.DNSSEC(u.Address())
	return upstreamEntry{
		ID: u.ID, Address: u.String(), Encrypted: u.Encrypted(), DNSSEC: state, CheckedAt: optional(at),
	}
}

func (a api) upstreams(w http.ResponseWriter, r *http.Request) error {
	us, err := a.DNSConf.Upstreams(r.Context())
	if err != nil {
		return err
	}
	b := upstreamsBody{Upstreams: make([]upstreamEntry, 0, len(us))}
	for _, u := range us {
		b.Upstreams = append(b.Upstreams, a.upstreamEntry(u))
	}
	return ok(w, b)
}

type addUpstreamBody struct {
	Address string `json:"address"`
}

func (a api) addUpstream(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[addUpstreamBody](w, r)
	if err != nil {
		return err
	}
	u, err := a.DNSConf.AddUpstream(r.Context(), b.Address)
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusCreated, a.upstreamEntry(u))
	return nil
}

func (a api) removeUpstream(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.DNSConf.RemoveUpstream(r.Context(), id))
}

type orderBody struct {
	IDs []int64 `json:"ids"` // of all upstreams
}

func (a api) orderUpstreams(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[orderBody](w, r)
	if err != nil {
		return err
	}
	return done(w, a.DNSConf.OrderUpstreams(r.Context(), b.IDs))
}

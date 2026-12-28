package httpapi

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/trick77/homeguard/internal/addrinfo"
)

type addrInfoBody struct {
	KeySet       bool       `json:"keySet"`
	Status       string     `json:"status"`       // off, ready, key_refused, quota or failing
	LastError    string     `json:"lastError"`    // "" unless failing or key_refused
	QuotaResetAt *time.Time `json:"quotaResetAt"` // null unless quota
}

func (a api) addrInfo(w http.ResponseWriter, r *http.Request) error {
	s, err := a.AddrInfo.State(r.Context())
	if err != nil {
		return err
	}
	return ok(w, addrInfoBody{
		KeySet: s.KeySet, Status: s.Status, LastError: s.LastError, QuotaResetAt: optional(s.QuotaResetAt),
	})
}

type addrInfoKeyBody struct {
	Key string `json:"key"`
}

func (a api) setAddrInfoKey(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[addrInfoKeyBody](w, r)
	if err != nil {
		return err
	}
	return done(w, a.AddrInfo.SetKey(r.Context(), b.Key))
}

func (a api) removeAddrInfoKey(w http.ResponseWriter, r *http.Request) error {
	return done(w, a.AddrInfo.RemoveKey(r.Context()))
}

type addrLookupRequest struct {
	Addresses []string `json:"addresses"`
}

type addrLookupBody struct {
	Details []addrinfo.Info `json:"details"` // without the addresses nothing is known about
	Status  string          `json:"status"`
}

func (a api) lookupAddresses(w http.ResponseWriter, r *http.Request) error {
	b, err := decode[addrLookupRequest](w, r)
	if err != nil {
		return err
	}
	details, s, err := a.AddrInfo.Lookup(r.Context(), b.Addresses)
	if err != nil {
		return err
	}
	return ok(w, addrLookupBody{Details: details, Status: s.Status})
}

// publicAnswer says whether an answer_ip can be looked up.
func publicAnswer(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && addrinfo.Public(a)
}

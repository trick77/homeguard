package httpapi

import (
	"context"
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

type publicAddrBody struct {
	KeySet    bool             `json:"keySet"`    // false: nothing is checked
	Failing   bool             `json:"failing"`   // a check ended and addresses is not all there should be
	Addresses []ownAddressBody `json:"addresses"` // the home's own, IPv4 first
	CheckedAt *time.Time       `json:"checkedAt"` // of the oldest of them, null without one
}

type ownAddressBody struct {
	Address   string `json:"address"`
	Threat    string `json:"threat"`
	FeedCount int64  `json:"feedCount"`
}

func (a api) publicAddress(ctx context.Context) (publicAddrBody, error) {
	s, err := a.OwnAddr(ctx)
	if err != nil {
		return publicAddrBody{}, err
	}
	b := publicAddrBody{KeySet: s.KeySet, Failing: s.Failing, Addresses: []ownAddressBody{}}
	for _, i := range s.Addresses {
		b.Addresses = append(b.Addresses, ownAddressBody{Address: i.Address, Threat: i.Threat, FeedCount: i.FeedCount})
		if at := i.CheckedAt.UTC(); b.CheckedAt == nil || at.Before(*b.CheckedAt) {
			b.CheckedAt = &at
		}
	}
	return b, nil
}

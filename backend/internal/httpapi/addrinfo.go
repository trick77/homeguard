package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/trick77/homeguard/internal/addrinfo"
	"github.com/trick77/homeguard/internal/asnet"
	"github.com/trick77/homeguard/internal/store"
)

type addrInfoBody struct {
	KeySet       bool       `json:"keySet"`
	Status       string     `json:"status"`       // off, ready, key_refused, quota or failing
	LastError    string     `json:"lastError"`    // "" unless failing or key_refused
	QuotaResetAt *time.Time `json:"quotaResetAt"` // null unless quota

	NetworksAt    *time.Time `json:"networksAt"`    // when the networks were downloaded, null while there are none
	NetworksError string     `json:"networksError"` // of the last download, "" when it went well
}

func (a api) addrInfo(w http.ResponseWriter, r *http.Request) error {
	s, err := a.AddrInfo.State(r.Context())
	if err != nil {
		return err
	}
	n := a.Networks.State()
	return ok(w, addrInfoBody{
		KeySet: s.KeySet, Status: s.Status, LastError: s.LastError, QuotaResetAt: optional(s.QuotaResetAt),
		NetworksAt: optional(n.UpdatedAt), NetworksError: n.LastError,
	})
}

// network answers with all about the network of an address, 404 for one in none, 409 while no networks are there.
func (a api) network(w http.ResponseWriter, r *http.Request) error {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		return badRequest("that is not an IP address")
	}
	if a.Networks.State().UpdatedAt.IsZero() {
		return asnet.ErrNone
	}
	d, found, err := a.Networks.Details(ip)
	if err != nil {
		return err
	}
	if !found || !addrinfo.Public(ip) {
		return sql.ErrNoRows
	}
	return ok(w, d)
}

// addNetworks sets whose the public addresses of rows are; field names a row's address and where its network goes.
func addNetworks[T any](a api, rows []T, field func(*T) (string, **asnet.Network)) {
	addrs := make([]string, 0, len(rows))
	for i := range rows {
		if ip, _ := field(&rows[i]); publicAnswer(ip) {
			addrs = append(addrs, ip)
		}
	}
	networks, err := a.Networks.Find(addrs)
	if err != nil { // no reason to keep the rows back
		a.Log.Warn("the names of some networks are missing", "err", err)
	}
	for i := range rows {
		ip, to := field(&rows[i])
		if n, ok := networks[ip]; ok {
			*to = &n
		}
	}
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
	Fresh     bool     `json:"fresh"` // ask the gateway, whatever is known already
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
	lookup := a.AddrInfo.Lookup
	if b.Fresh {
		lookup = func(ctx context.Context, addrs []string) ([]addrinfo.Info, addrinfo.State, error) {
			return a.AddrInfo.LookupWithin(ctx, addrs, 0)
		}
	}
	details, s, err := lookup(r.Context(), b.Addresses)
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
	Network   *ownNetworkBody  `json:"network"`   // null: no IPv6 at home, or not checked
	// NetworkFailing: a check ended and the IPv6 network is not checked, also when the gateway answered without looking
	// into it. No part of failing.
	NetworkFailing bool       `json:"networkFailing"`
	CheckedAt      *time.Time `json:"checkedAt"` // of the oldest of addresses and network, null without one
}

// ownNetworkBody is what is listed in the home's IPv6 network, without the addresses in publicAddrBody.
type ownNetworkBody struct {
	Prefix string              `json:"prefix"`
	Count  int64               `json:"count"`  // of all, listed may be cut off
	Listed []listedAddressBody `json:"listed"` // ascending
}

type listedAddressBody struct {
	ownAddressBody
	Device string `json:"device"` // the name of the one that has it, "" for unknown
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
	b := publicAddrBody{
		KeySet: s.KeySet, Failing: s.Failing, NetworkFailing: s.NetworkFailing, Addresses: []ownAddressBody{},
	}
	checked := func(at time.Time) {
		if at = at.UTC(); b.CheckedAt == nil || at.Before(*b.CheckedAt) {
			b.CheckedAt = &at
		}
	}
	for _, i := range s.Addresses {
		b.Addresses = append(b.Addresses, ownAddressBody{Address: i.Address, Threat: i.Threat, FeedCount: i.FeedCount})
		checked(i.CheckedAt)
	}
	if s.Network == nil {
		return b, nil
	}
	checked(s.Network.CheckedAt)
	b.Network = &ownNetworkBody{Prefix: s.Network.Prefix, Count: s.Network.Count, Listed: []listedAddressBody{}}
	for _, l := range s.Network.Listed {
		own := slices.IndexFunc(b.Addresses, func(o ownAddressBody) bool { return o.Address == l.Address })
		if own >= 0 {
			// Homeguard's own shows once, with the worse of the two ratings: they may be of different days.
			b.Network.Count--
			if o := &b.Addresses[own]; l.FeedCount > o.FeedCount {
				o.Threat, o.FeedCount = l.Threat, l.FeedCount
			}
			continue
		}
		name, err := a.deviceName(ctx, l.Address)
		if err != nil {
			return publicAddrBody{}, err
		}
		b.Network.Listed = append(b.Network.Listed, listedAddressBody{
			ownAddressBody: ownAddressBody{Address: l.Address, Threat: l.Threat, FeedCount: l.FeedCount}, Device: name,
		})
	}
	return b, nil
}

// deviceName is the name of the device last seen at ip, as device_addr has it; "" for none.
func (a api) deviceName(ctx context.Context, ip string) (name string, err error) {
	err = a.DB.QueryRowContext(ctx, `SELECT `+store.DeviceLabel+` FROM device_addr a JOIN device d ON d.id = a.device_id
		WHERE a.ip = ?`, ip).Scan(&name)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("name the device at an address: %w", err)
	}
	return name, nil
}

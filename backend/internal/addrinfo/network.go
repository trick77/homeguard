package addrinfo

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// networkSetting keeps the last answer about a network: a restart must not cost quota again.
const networkSetting = "addr_info_network" // of the table setting

// blindFor is how long an answer counts for which the gateway did not look: once it can, waiting a day for it would show
// nothing although there is a result to be had. More often would cost quota.
const blindFor = 6 * time.Hour

// Network is which addresses inside an IPv6 network are on threat feeds.
type Network struct {
	Prefix    string    `json:"prefix"`
	CheckedAt time.Time `json:"checkedAt"`
	// Looked is false when the gateway answered without looking for them: that is not "none".
	Looked bool            `json:"looked"`
	Listed []ListedAddress `json:"listed"` // the first ones
	Count  int64           `json:"count"`  // of all
}

// ListedAddress is an address on a threat feed.
type ListedAddress struct {
	Address   string `json:"address"`
	Threat    string `json:"threat"`
	FeedCount int64  `json:"feedCount"`
}

// NetworkWithin returns what is known about an IPv6 network. The gateway is asked first when that is older than maxAge.
// nil: nothing is known; as with Lookup a failing gateway is no error, the State tells. ErrInvalid for a network that
// is not a public IPv6 one.
func (s *Service) NetworkWithin(ctx context.Context, p netip.Prefix, maxAge time.Duration) (*Network, State, error) {
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || !Public(p.Addr()) {
		return nil, State{}, fmt.Errorf("%w: not a public IPv6 network", ErrInvalid)
	}
	p = p.Masked()
	n, err := s.storedNetwork(ctx, p)
	if err != nil {
		return nil, State{}, err
	}
	if n != nil && !n.Looked {
		maxAge = min(maxAge, blindFor)
	}
	if n == nil || n.CheckedAt.Before(s.opt.Now().Add(-maxAge)) {
		if err := s.refreshNetwork(ctx, p); err != nil {
			return nil, State{}, err
		}
		if n, err = s.storedNetwork(ctx, p); err != nil {
			return nil, State{}, err
		}
	}
	st, err := s.State(ctx)
	return n, st, err
}

func (s *Service) refreshNetwork(ctx context.Context, p netip.Prefix) error {
	select {
	case s.turn <- struct{}{}:
		defer func() { <-s.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	key, gen, err := s.permit(ctx)
	if err != nil || key == "" {
		return err
	}
	// The answer is paid for even if the caller goes away.
	ctx = context.WithoutCancel(ctx)
	answer, err := s.gateway.whois(ctx, key, []string{p.String()})
	s.settle(gen, key, err)
	if err != nil {
		return nil //nolint:nilerr // settle keeps it for State
	}
	n := answer.network(p)
	n.CheckedAt = s.opt.Now().UTC()
	value, err := json.Marshal(n)
	if err != nil {
		return err
	}
	if _, err := s.opt.DB.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, networkSetting, string(value)); err != nil {
		return fmt.Errorf("store the listed addresses: %w", err)
	}
	return nil
}

// storedNetwork returns the last answer, nil when there is none or it is about another network than p.
func (s *Service) storedNetwork(ctx context.Context, p netip.Prefix) (*Network, error) {
	var value string
	err := s.opt.DB.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, networkSetting).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the listed addresses: %w", err)
	}
	var n Network
	if err := json.Unmarshal([]byte(value), &n); err != nil {
		s.opt.Log.Warn("the stored listed addresses cannot be read, they are asked for again", "err", err)
		n = Network{}
	}
	if n.Prefix != p.String() {
		return nil, nil
	}
	return &n, nil
}

// network is what the answer says about p, the only thing asked about.
func (a whoisAnswer) network(p netip.Prefix) Network {
	n := Network{Prefix: p.String(), Listed: []ListedAddress{}}
	matches := slices.Clone(a.Unmatched)
	for _, r := range a.Results {
		matches = append(matches, r.Matches...)
	}
	for _, m := range matches {
		if m.ListedAddresses == nil {
			continue
		}
		n.Looked = true
		for _, l := range m.ListedAddresses {
			addr, err := netip.ParseAddr(l.Address)
			if err != nil || !p.Contains(addr) {
				continue
			}
			if l.Level != ThreatMalicious {
				l.Level = ThreatSuspicious // it is listed, whatever a new level is called
			}
			n.Listed = append(n.Listed, ListedAddress{
				Address: addr.String(), Threat: l.Level, FeedCount: max(l.FeedCount, 1),
			})
		}
		n.Count = max(m.ListedAddressCount, int64(len(n.Listed)))
		break
	}
	return n
}

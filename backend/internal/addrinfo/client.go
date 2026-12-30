package addrinfo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// maxAnswer is the most that is read of an answer.
const maxAnswer = 1 << 20

// Error codes of the gateway that hold back further calls.
const (
	codeQuota       = "quota_exceeded"
	codeRateLimited = "rate_limited"
)

// keyCodes are the error codes that no call gets past before the key is changed.
var keyCodes = []string{"invalid_key", "inactive_key", "disabled_account", "missing_api_key"}

// gatewayError is an answer other than 200.
type gatewayError struct {
	status     int
	code       string        // the gateway's, "" when the body names none
	resetAt    time.Time     // zero for none
	retryAfter time.Duration // 0 for none
}

func (e *gatewayError) Error() string {
	s := "the gateway answered with status " + strconv.Itoa(e.status)
	if e.code != "" {
		s += " (" + e.code + ")"
	}
	return s
}

// gateway is ipverse's Lens gateway.
type gateway struct {
	http *http.Client
	url  string // of the lookup
}

type whoisRequest struct {
	Queries []string `json:"queries"`
}

// whoisAnswer holds what is used of an answer; the gateway may add fields at any time.
type whoisAnswer struct {
	Results []struct {
		ASN int64 `json:"asn"`
		AS  *struct {
			Organization string `json:"organization"`
			CountryCode  string `json:"country_code"`
			Category     string `json:"category"`
			NetworkRole  string `json:"network_role"`
			Reputation   *struct {
				Level          string  `json:"level"`
				FlaggedPercent float64 `json:"flagged_percent"`
			} `json:"reputation"`
		} `json:"as"`
		Matches []whoisMatch `json:"matches"`
	} `json:"results"`
	Unmatched []whoisMatch `json:"unmatched"`
	Invalid   []struct {
		Query string `json:"query"`
	} `json:"invalid"`
}

type whoisMatch struct {
	Query             string `json:"query"`
	MatchedPrefix     string `json:"matched_prefix"`
	PrefixCountryCode string `json:"prefix_country_code"`
	IPClass           string `json:"ip_class"`
	Hostname          string `json:"hostname"`
	Threat            *struct {
		Level     string `json:"level"`
		FeedCount int64  `json:"feed_count"`
	} `json:"threat"`
	// Of an IPv6 network: nil when the gateway did not look for them, empty when there are none.
	ListedAddresses []struct {
		Address   string `json:"address"`
		Level     string `json:"level"`
		FeedCount int64  `json:"feed_count"`
	} `json:"listed_addresses"`
	ListedAddressCount int64 `json:"listed_address_count"`
}

// lookup asks for addrs and returns what to store, without CheckedAt. Only an address the gateway rejected is missing:
// that one was not billed.
func (g gateway) lookup(ctx context.Context, key string, addrs []string) ([]Info, error) {
	answer, err := g.whois(ctx, key, addrs)
	if err != nil {
		return nil, err
	}
	return answer.infos(addrs), nil
}

// whois asks for addresses or networks.
func (g gateway) whois(ctx context.Context, key string, queries []string) (*whoisAnswer, error) {
	body, err := json.Marshal(whoisRequest{Queries: queries})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := g.http.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			if ue.Timeout() {
				return nil, errors.New("the gateway did not answer in time")
			}
			err = ue.Err // without the URL
		}
		return nil, fmt.Errorf("the gateway cannot be reached: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, fmt.Errorf("the gateway's answer broke off: %w", err)
	}
	if len(data) > maxAnswer {
		return nil, errors.New("the gateway's answer is too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, readError(resp, data)
	}
	var answer whoisAnswer
	if err := json.Unmarshal(data, &answer); err != nil {
		return nil, errors.New("the gateway's answer cannot be read")
	}
	if answer.Results == nil && answer.Unmatched == nil && answer.Invalid == nil {
		// JSON of something else: taken as it is, every address would be stored as unknown.
		return nil, errors.New("the gateway's answer cannot be read")
	}
	return &answer, nil
}

func readError(resp *http.Response, data []byte) error {
	var b struct {
		Error  string `json:"error"`
		Detail struct {
			ResetAt string `json:"reset_at"`
		} `json:"detail"`
	}
	_ = json.Unmarshal(data, &b) // a proxy in between answers without JSON, the status still tells
	e := &gatewayError{status: resp.StatusCode, code: b.Error}
	if t, err := time.Parse(time.RFC3339, b.Detail.ResetAt); err == nil {
		e.resetAt = t
	}
	if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
		e.retryAfter = time.Duration(min(n, int(maxRetryAfter/time.Second))) * time.Second
	}
	return e
}

// infos maps the answer to the addresses asked for, in their order.
func (a whoisAnswer) infos(addrs []string) []Info {
	found := make(map[string]Info, len(addrs))
	add := func(m whoisMatch, i Info) {
		i.Address = canonical(m.Query)
		if _, twice := found[i.Address]; twice {
			return
		}
		i.Prefix, i.PrefixCountry, i.IPClass, i.Hostname = m.MatchedPrefix, m.PrefixCountryCode, m.IPClass, m.Hostname
		if m.Threat != nil {
			i.Threat, i.FeedCount = m.Threat.Level, m.Threat.FeedCount
		}
		found[i.Address] = i
	}
	for _, r := range a.Results {
		network := Info{Routed: true, ASN: r.ASN}
		if as := r.AS; as != nil {
			network.Organization, network.ASCountry = as.Organization, as.CountryCode
			network.Category, network.NetworkRole = as.Category, as.NetworkRole
			if as.Reputation != nil {
				network.Reputation, network.FlaggedPercent = as.Reputation.Level, as.Reputation.FlaggedPercent
			}
		}
		for _, m := range r.Matches {
			add(m, network)
		}
	}
	for _, m := range a.Unmatched {
		add(m, Info{})
	}
	rejected := make([]string, 0, len(a.Invalid))
	for _, i := range a.Invalid {
		rejected = append(rejected, canonical(i.Query))
	}
	out := make([]Info, 0, len(addrs))
	for _, addr := range addrs {
		i, ok := found[addr]
		if !ok {
			if slices.Contains(rejected, addr) {
				continue
			}
			i.Address = addr // billed all the same, so it is stored
		}
		i.normalize()
		out = append(out, i)
	}
	return out
}

// canonical is an address as query.answer_ip has it, "" for none.
func canonical(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}

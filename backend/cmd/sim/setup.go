package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"slices"
	"strings"
	"time"

	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/sim/seed"
	"github.com/trick77/homeguard/internal/sim/world"
)

const (
	channelName = "simulator"
	kidsName    = "Kids" // the profile with Safe Search and "DNS stays here"

	requestTimeout = 30 * time.Second // a login may queue for 15 s
	maxResponse    = 1 << 20
	maxErrorBody   = 200

	// hangGuard ends a wait for something that takes a moment.
	hangGuard  = 60 * time.Second
	healthPoll = 200 * time.Millisecond
	listPoll   = 500 * time.Millisecond
)

// client sets homeguard up through its API, as the owner would in the UI.
type client struct {
	base                 string // without a trailing slash
	http                 *http.Client
	healthPoll, listPoll time.Duration
}

func newClient(base string) (*client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("cookie jar: %w", err)
	}
	return &client{
		base: strings.TrimSuffix(base, "/"),
		// A transport of its own: the default one would use the environment's proxy.
		http:       &http.Client{Jar: jar, Transport: &http.Transport{}, Timeout: requestTimeout},
		healthPoll: healthPoll, listPoll: listPoll,
	}, nil
}

// statusError is an answer with another status than the expected one.
type statusError struct {
	method, path string
	status       int
	body         string // its beginning
}

func (e *statusError) Error() string {
	return fmt.Sprintf("%s %s: status %d: %s", e.method, e.path, e.status, e.body)
}

// statusOf returns the status of a statusError, 0 for any other error and for none.
func statusOf(err error) int {
	if e, ok := errors.AsType[*statusError](err); ok {
		return e.status
	}
	return 0
}

// call sends in as JSON, nil for no body, and reads the answer into out, nil for none.
func (c *client) call(ctx context.Context, method, path string, want int, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err // it names the method and the URL
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	if resp.StatusCode != want {
		text := strings.TrimSpace(string(answer[:min(len(answer), maxErrorBody)]))
		return &statusError{method: method, path: path, status: resp.StatusCode, body: text}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	return nil
}

// poll calls check until it reports true or fails, ctx ends or hangGuard is over; then problem says what is missing.
func poll(ctx context.Context, every time.Duration, check func() (bool, error), problem func() error) error {
	guard := time.NewTimer(hangGuard)
	defer guard.Stop()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if ok, err := check(); ok || err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-guard.C:
			return problem()
		case <-tick.C:
		}
	}
}

// listsAt returns the URLs of the lists of the server at base.
func listsAt(base string) seed.Lists {
	return seed.Lists{
		AdsURL: base + "/ads.txt", ThreatURL: base + "/threat.txt",
		ResolversURL: base + "/resolvers.txt", EnginesURL: base + "/engines.txt",
	}
}

// setUpWhenReady waits for the server, logs in with password, adds the lists and the notification channel of the
// server at listsURL, switches the registry lookups off and the rebinding protection on, adds the decoy name, puts the
// device named kid into the Kids profile and waits for the lists. The lists and the channel that are there already are
// left alone: the seeded database has the lists, and homeguard loads one that never was at its start.
func (c *client) setUpWhenReady(
	ctx context.Context, password, listsURL, kid string, printf func(format string, args ...any),
) error {
	if err := c.waitReady(ctx); err != nil {
		return err
	}
	if err := c.logIn(ctx, password); err != nil {
		return err
	}
	listsURL = strings.TrimSuffix(listsURL, "/")
	urls := listsAt(listsURL)
	if err := c.addLists(ctx, map[string]string{
		urls.AdsURL: "ads", urls.ThreatURL: "threat", urls.ResolversURL: "resolvers", urls.EnginesURL: "engines",
	}); err != nil {
		return err
	}
	if err := c.addChannel(ctx, "generic+"+listsURL+"/notify", printf); err != nil {
		return err
	}
	if err := c.switchOffRDAP(ctx); err != nil {
		return err
	}
	if err := c.protectFromRebinding(ctx); err != nil {
		return err
	}
	if err := c.addDecoy(ctx, world.Decoy, printf); err != nil {
		return err
	}
	if err := c.setUpKids(ctx, kid, printf); err != nil {
		return err
	}
	return c.waitLists(ctx, []string{urls.AdsURL, urls.ThreatURL, urls.ResolversURL, urls.EnginesURL})
}

func (c *client) waitReady(ctx context.Context) error {
	var last error
	return poll(ctx, c.healthPoll, func() (bool, error) {
		last = c.call(ctx, http.MethodGet, "/healthz", http.StatusOK, nil, nil)
		return last == nil, nil
	}, func() error { return fmt.Errorf("no answer within %s: %w", hangGuard, last) })
}

// logIn sets the password of a new server and logs in to one that has a password.
func (c *client) logIn(ctx context.Context, password string) error {
	var state struct {
		Setup bool `json:"setup"`
	}
	if err := c.call(ctx, http.MethodGet, "/api/v1/auth/state", http.StatusOK, nil, &state); err != nil {
		return err
	}
	path := "/api/v1/auth/setup"
	if state.Setup {
		path = "/api/v1/auth/login"
	}
	err := c.call(ctx, http.MethodPost, path, http.StatusNoContent, map[string]string{"password": password}, nil)
	if state.Setup && statusOf(err) == http.StatusUnauthorized {
		return fmt.Errorf("the kept database has another password, give it with -password or drop -keep: %w", err)
	}
	return err
}

// list is what the simulator needs of a block list.
type list struct {
	ID        int64      `json:"id"`
	URL       string     `json:"url"`
	Enabled   bool       `json:"enabled"`
	Rules     int        `json:"rules"`
	UpdatedAt *time.Time `json:"updatedAt"` // nil: never loaded
	Error     string     `json:"error"`
}

func (c *client) lists(ctx context.Context) ([]list, error) {
	var b struct {
		Lists []list `json:"lists"`
	}
	err := c.call(ctx, http.MethodGet, "/api/v1/lists", http.StatusOK, nil, &b)
	return b.Lists, err
}

// addLists adds the lists of a map from URL to class that are not there.
func (c *client) addLists(ctx context.Context, classes map[string]string) error {
	have, err := c.lists(ctx)
	if err != nil {
		return err
	}
	for url, class := range classes {
		if slices.ContainsFunc(have, func(l list) bool { return l.URL == url }) {
			continue
		}
		err := c.call(ctx, http.MethodPost, "/api/v1/lists", http.StatusCreated,
			map[string]string{"url": url, "class": class}, nil)
		if err != nil && statusOf(err) != http.StatusConflict { // a conflict: it is there
			return err
		}
	}
	return nil
}

// waitLists waits until the lists with these URLs are loaded. One the owner switched off in kept data never will be.
func (c *client) waitLists(ctx context.Context, urls []string) error {
	var pending []string
	return poll(ctx, c.listPoll, func() (bool, error) {
		have, err := c.lists(ctx)
		if err != nil {
			return false, err
		}
		pending = nil
		for _, url := range urls {
			i := slices.IndexFunc(have, func(l list) bool { return l.URL == url })
			switch {
			case i < 0:
				pending = append(pending, url+" is missing")
			case have[i].Enabled && (have[i].UpdatedAt == nil || have[i].Rules == 0):
				pending = append(pending, strings.TrimSpace(url+" "+have[i].Error))
			}
		}
		return len(pending) == 0, nil
	}, func() error {
		return fmt.Errorf("lists not loaded within %s: %s", hangGuard, strings.Join(pending, "; "))
	})
}

// refreshList has the list with this URL loaded anew. It does not wait for that.
func (c *client) refreshList(ctx context.Context, url string) error {
	have, err := c.lists(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(have, func(l list) bool { return l.URL == url })
	if i < 0 {
		return fmt.Errorf("no list %s", url)
	}
	return c.call(ctx, http.MethodPost, fmt.Sprintf("/api/v1/lists/%d/refresh", have[i].ID), http.StatusNoContent, nil, nil)
}

// addDecoy adds a decoy name unless there is one like it. The simulation goes on without it when homeguard refuses it:
// kept data may have a rewrite in its way.
func (c *client) addDecoy(ctx context.Context, name string, printf func(format string, args ...any)) error {
	const path = "/api/v1/decoys"
	type decoy struct {
		Name string `json:"name"`
	}
	var b struct {
		Decoys []decoy `json:"decoys"`
	}
	if err := c.call(ctx, http.MethodGet, path, http.StatusOK, nil, &b); err != nil {
		return err
	}
	if slices.Contains(b.Decoys, decoy{name}) {
		return nil
	}
	err := c.call(ctx, http.MethodPost, path, http.StatusCreated, decoy{name}, nil)
	if status := statusOf(err); status >= 400 && status < 500 {
		printf("no decoy name: %v", err)
		return nil
	}
	return err
}

// named is a policy or device.
type named struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

const devicesPath = "/api/v1/devices"

// device returns the id of the device with this name, false when there is none.
func (c *client) device(ctx context.Context, name string) (id int64, ok bool, err error) {
	var b struct {
		Devices []named `json:"devices"`
	}
	if err := c.call(ctx, http.MethodGet, devicesPath, http.StatusOK, nil, &b); err != nil {
		return 0, false, err
	}
	i := slices.IndexFunc(b.Devices, func(d named) bool { return d.Name == name })
	if i < 0 {
		return 0, false, nil
	}
	return b.Devices[i].ID, true, nil
}

// freeze limits the device with this name to the domains it knows. One that is frozen already stays as it is.
func (c *client) freeze(ctx context.Context, name string) error { return c.hold(ctx, name, "freeze") }

// ban has the device with this name refused every name.
func (c *client) ban(ctx context.Context, name string) error { return c.hold(ctx, name, "ban") }

func (c *client) hold(ctx context.Context, name, how string) error {
	id, ok, err := c.device(ctx, name)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("no device %s", name)
	}
	return c.call(ctx, http.MethodPut, fmt.Sprintf("%s/%d/%s", devicesPath, id, how), http.StatusNoContent, nil, nil)
}

// addChannel adds the notification channel unless there is one. The simulation goes on without it when homeguard
// refuses the URL.
func (c *client) addChannel(ctx context.Context, url string, printf func(format string, args ...any)) error {
	const path = "/api/v1/channels"
	type channel struct {
		Name string `json:"name"`
	}
	var b struct {
		Channels []channel `json:"channels"`
	}
	if err := c.call(ctx, http.MethodGet, path, http.StatusOK, nil, &b); err != nil {
		return err
	}
	if slices.Contains(b.Channels, channel{channelName}) {
		return nil
	}
	err := c.call(ctx, http.MethodPost, path, http.StatusCreated,
		map[string]string{"name": channelName, "url": url}, nil)
	if status := statusOf(err); status >= 400 && status < 500 {
		printf("no notification channel: %v", err)
		return nil
	}
	return err
}

// setUpKids makes the Kids profile unless there is one, sets what it is for (Safe Search, "DNS stays here", a blocked service) and puts the device
// named kid into it, all again with kept data. The simulation goes on when the owner renamed the device there.
func (c *client) setUpKids(ctx context.Context, kid string, printf func(format string, args ...any)) error {
	const policies = "/api/v1/policies"
	var have struct {
		Policies []named `json:"policies"`
	}
	if err := c.call(ctx, http.MethodGet, policies, http.StatusOK, nil, &have); err != nil {
		return err
	}
	var kids named
	if i := slices.IndexFunc(have.Policies, func(p named) bool { return p.Name == kidsName }); i >= 0 {
		kids = have.Policies[i]
	} else if err := c.call(ctx, http.MethodPost, policies, http.StatusCreated,
		map[string]string{"name": kidsName}, &kids); err != nil {
		return err
	}
	if err := c.call(ctx, http.MethodPut, fmt.Sprintf("%s/%d", policies, kids.ID), http.StatusNoContent,
		map[string]any{
			"safeSearch": true, "youtube": safesearch.YouTubeModerate, "keepDns": true, "services": []string{"twitch"},
		}, nil); err != nil {
		return err
	}
	id, ok, err := c.device(ctx, kid)
	if err != nil {
		return err
	}
	if !ok {
		printf("no device %s for the profile %s", kid, kidsName)
		return nil
	}
	return c.call(ctx, http.MethodPut, fmt.Sprintf("%s/%d/policy", devicesPath, id), http.StatusNoContent,
		map[string]int64{"policy": kids.ID}, nil)
}

// switchOffRDAP keeps the invented names from the real registries and leaves the other settings as they are.
func (c *client) switchOffRDAP(ctx context.Context) error {
	const path = "/api/v1/behaviour"
	var settings map[string]json.RawMessage
	if err := c.call(ctx, http.MethodGet, path, http.StatusOK, nil, &settings); err != nil {
		return err
	}
	settings["rdap"] = json.RawMessage("false")
	return c.call(ctx, http.MethodPut, path, http.StatusOK, settings, nil)
}

// protectFromRebinding switches on what a new homeguard has off, and leaves the other settings as they are.
func (c *client) protectFromRebinding(ctx context.Context) error {
	const path = "/api/v1/dns"
	var settings map[string]json.RawMessage
	if err := c.call(ctx, http.MethodGet, path, http.StatusOK, nil, &settings); err != nil {
		return err
	}
	delete(settings, "queryRows") // counts, no settings: homeguard refuses them
	delete(settings, "cacheEntries")
	settings["rebindProtection"] = json.RawMessage("true")
	return c.call(ctx, http.MethodPut, path, http.StatusOK, settings, nil)
}

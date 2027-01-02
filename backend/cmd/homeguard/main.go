// Command homeguard is the server: the filtering DNS proxy, the JSON API and the embedded UI.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/env"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/version"
	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/homeguard/internal/addrinfo"
	"github.com/trick77/homeguard/internal/asnet"
	"github.com/trick77/homeguard/internal/authn"
	"github.com/trick77/homeguard/internal/backup"
	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/config"
	"github.com/trick77/homeguard/internal/detectiontest"
	"github.com/trick77/homeguard/internal/device"
	"github.com/trick77/homeguard/internal/dhcpseen"
	"github.com/trick77/homeguard/internal/dnsconf"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/httpapi"
	"github.com/trick77/homeguard/internal/identify"
	"github.com/trick77/homeguard/internal/incident"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/llm"
	"github.com/trick77/homeguard/internal/logring"
	"github.com/trick77/homeguard/internal/lookback"
	"github.com/trick77/homeguard/internal/mdnsaddr"
	"github.com/trick77/homeguard/internal/mdnsname"
	"github.com/trick77/homeguard/internal/neigh"
	"github.com/trick77/homeguard/internal/oui"
	"github.com/trick77/homeguard/internal/ownaddr"
	"github.com/trick77/homeguard/internal/querylog"
	"github.com/trick77/homeguard/internal/rdap"
	"github.com/trick77/homeguard/internal/redirect"
	"github.com/trick77/homeguard/internal/safesearch"
	"github.com/trick77/homeguard/internal/services"
	"github.com/trick77/homeguard/internal/silent"
	"github.com/trick77/homeguard/internal/stats"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/homeguard/internal/update"
	"github.com/trick77/homeguard/web"
)

const (
	// shutdownTimeout lets in-flight requests finish on SIGTERM.
	shutdownTimeout = 5 * time.Second
	reloadTimeout   = 30 * time.Second
	addrInfoTimeout = 15 * time.Second
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		addr := env.New(os.Getenv).String("BACKEND_ADDR", config.DefaultAddr)
		os.Exit(httpx.Healthcheck(httpx.LocalURL(addr, "/healthz")))
	}
	if len(os.Args) > 1 && os.Args[1] == "reset-password" {
		err := resetPassword(context.Background(), os.Getenv)
		// Removed before but not restarted since: the server still asks for the old one. An error here would stop the
		// documented command line in front of the restart it needs.
		if err != nil && !errors.Is(err, authn.ErrNoPassword) {
			fmt.Fprintln(os.Stderr, "homeguard: "+err.Error())
			os.Exit(1)
		}
		fmt.Println("No password is set any more. Restart homeguard, then open the UI at once: " +
			"whoever comes first sets the new one.")
		return
	}
	// A bad BACKEND_LOG_LEVEL fails boot instead of logging at info.
	log, err := logging.Setup(logging.Options{Level: os.Getenv("BACKEND_LOG_LEVEL"), LevelVar: "BACKEND_LOG_LEVEL"})
	if err == nil {
		// Setup's own logger goes no further: the ring would miss its lines.
		ring := logring.New(logring.Size)
		log = slog.New(logring.Wrap(log.Handler(), ring))
		slog.SetDefault(log)
		err = serve(log, ring)
	}
	if err != nil {
		slog.Error("fatal", logging.Err(err))
		os.Exit(1)
	}
}

// resetPassword removes the password from the database of BACKEND_DATA_DIR. It needs none of the server's other
// settings: on OPNsense a shell does not have them.
func resetPassword(ctx context.Context, getenv func(string) string) (err error) {
	path := filepath.Join(env.New(getenv).String("BACKEND_DATA_DIR", config.DefaultDataDir), store.FileName)
	// Opening would create it: a wrong directory must not look like a success.
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("no database, is BACKEND_DATA_DIR right? %w", err)
	}
	st, err := store.Open(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := st.Close(); err == nil {
			err = cerr
		}
	}()
	return authn.Reset(ctx, st)
}

func serve(log *slog.Logger, ring *logring.Ring) (err error) {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	ctx, stop := run.Context(context.Background())
	defer stop()
	ctx, cancel := context.WithCancel(ctx)

	st, err := store.Open(ctx, filepath.Join(cfg.DataDir, store.FileName))
	if err != nil {
		cancel()
		return err
	}
	var wg sync.WaitGroup
	// In this order on every way out: the query log, the incidents and the behaviour engine still write what is queued.
	defer func() {
		cancel()
		wg.Wait()
		if cerr := st.Close(); err == nil {
			err = cerr
		}
	}()

	a, err := wire(ctx, cfg, st, log, ring, net.DefaultResolver)
	if err != nil {
		return err
	}

	socks, err := dnsproxy.Listen(ctx, cfg.DNSAddrs)
	if err != nil {
		return err
	}
	dnsErr := make(chan error, 1)
	// The statistics end after the DNS server, not with ctx: their last write takes what it counted until then.
	statsCtx, stopStats := context.WithCancel(context.WithoutCancel(ctx))
	wg.Go(func() { a.statistics(statsCtx) })
	wg.Go(func() {
		defer stopStats()
		// A server without its DNS side is down: stop, the service's supervisor starts it again.
		dnsErr <- a.proxy.Run(ctx, socks)
		cancel()
	})
	for _, runner := range a.background {
		wg.Go(func() { runner(ctx) })
	}

	log.Info("starting homeguard", "version", version.String(), "addr", cfg.Addr, "dns_addr", cfg.DNSAddrs)
	if err := httpx.Serve(ctx, httpx.NewServer(cfg.Addr, a.handler), shutdownTimeout); err != nil {
		return err
	}
	if err := <-dnsErr; err != nil {
		return fmt.Errorf("dns: %w", err)
	}
	return nil
}

// app is everything serve runs.
type app struct {
	proxy      *dnsproxy.Server
	incidents  *incident.Tracker
	background []func(context.Context)
	statistics func(context.Context) // the collector, which outlives proxy
	handler    http.Handler
}

// wire builds the app and replaces net.DefaultResolver; host is the host's own.
func wire(
	ctx context.Context, cfg config.Config, st *store.Store, log *slog.Logger, ring *logring.Ring, host hostResolver,
) (*app, error) {
	// Filter and manager need each other, as do the manager and the proxy, the proxy and the devices, whose names and
	// policies the two ask each other for, the proxy and the recorders, the devices and the engine, and the manager and
	// the look back. The closures are first called by manager.Start and the goroutines serve starts, when all of it is
	// set.
	var (
		earlier  *lookback.Runner
		manager  *lists.Manager
		proxy    *dnsproxy.Server
		devices  *device.Devices
		recorder event.Recorder
		engine   *behaviour.Engine
	)
	client := &http.Client{}
	f := filter.New(filter.Options{
		Dir: cfg.DataDir, Refresh: cfg.Refresh, Client: client, Log: log,
		OnUpdate: func(s filter.ListState) { manager.Updated(s) },
	})
	manager = lists.New(lists.Options{
		DB: st.DB, Filter: f, Log: log,
		OnPolicyPause: func(policy int64, until time.Time) { proxy.SetPolicyPause(policy, until) },
		OnSafeSearch:  func(by map[int64]safesearch.Choice) { proxy.SetSafeSearch(safeSearch(by)) },
		OnKeepDNS:     func(on map[int64]bool) { proxy.SetKeepDNS(on) },
		OnServices:    func(by map[int64]services.Choice) { proxy.SetServices(by) },
		OnRoutes:      func(rs []lists.Route) { proxy.SetRoutes(proxyRoutes(rs)) },
		OnThreats:     func() { earlier.Wake() },
	})
	redirects, tests := redirect.New(nil), detectiontest.New(nil)
	proxy = dnsproxy.New(dnsproxy.Options{
		Local: cfg.Local, Clients: cfg.Clients, CacheSize: cfg.CacheSize,
		Matcher: tests.Matcher(f), Listed: f.ListedIn, Policy: func(client netip.Addr) int64 { return devices.Policy(client) },
		Frozen:   func(client netip.Addr, name string) (string, bool) { return devices.Refused(client, name) },
		Banned:   func(client netip.Addr) bool { return devices.Banned(client) },
		Check:    func(q redirect.Query) bool { return redirects.Asked(q) || tests.Asked(q) },
		Recorder: event.Func(func(e event.Event) { recorder.Record(e) }), Log: log,
	})
	// The notification library takes no dialer, it dials with the default resolver.
	net.DefaultResolver = processResolver(proxy, host)
	// The hosts of the lists and the models are looked up through the proxy itself, which needs the filter first.
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Resolver: proxy.Resolver()}).DialContext
	client.Transport = t

	var around *mdnsaddr.Finder
	neighbours := neigh.New()
	devices = device.New(device.Options{
		DB: st.DB, MAC: neighbours.Lookup, PTR: proxy.LookupPTR, Announced: mdnsname.Lookup, Log: log,
		Merged:  func(from, to int64) { engine.Merged(from, to) },
		Removed: func(id int64) { engine.Forget(id) },
		Unknown: func() { around.Wake() },
		Flush:   func(ctx context.Context) error { return engine.Flush(ctx) },
	})
	queries := querylog.New(querylog.Options{DB: st.DB, Device: devices.Resolve, Log: log})
	tracker, err := incident.New(incident.Options{
		DB: st.DB, Log: log, Device: devices.Resolve, Key: auth.DeriveKey(cfg.Secret, "channel-urls"),
		Refresh: cfg.Refresh, Tested: tests.Reported,
		RulesChanged: func() {
			// Not the request's context: the rule is written, the filter has to follow.
			rctx, cancel := context.WithTimeout(context.Background(), reloadTimeout)
			defer cancel()
			if err := manager.Reload(rctx); err != nil {
				log.Error("loading the changed rules failed", logging.Err(err))
			}
		},
	})
	if err != nil {
		return nil, err
	}
	earlier = lookback.New(lookback.Options{DB: st.DB, Match: f.Match, Open: tracker.OpenEarlier, Log: log})
	registry := &rdap.Client{HTTP: client} // it copies client: only after the transport is set
	opt := behaviour.Options{
		DB: st.DB, Log: log, Device: devices.Resolve, OpenIncident: tracker.OpenBehaviourTx, Digest: tracker.DigestTx,
		Wake: tracker.Wake, Registered: registry.Registered, Vendor: oui.Vendor, Explained: tracker.SetExplanation,
		AllowFrozen: devices.AllowFrozen, Local: cfg.Local.Domains,
	}
	models, err := addModels(&opt, cfg, t)
	if err != nil {
		return nil, err
	}
	engine = behaviour.New(opt)
	recorder = tests.Recorder(event.Multi(queries, tracker, engine), tracker)

	if err := devices.Load(ctx); err != nil {
		return nil, err
	}
	if err := manager.Start(ctx); err != nil {
		return nil, err
	}
	prober := dnsproxy.NewProber(nil)
	conf := newDNSConf(cfg, st, log, proxy, prober, queries, engine, devices)
	// Before the listeners serve: a pause or a rewrite survives a restart, and until then the proxy has no upstream.
	if err := conf.Start(ctx); err != nil {
		return nil, err
	}
	login, err := authn.New(ctx, authn.Options{Store: st, Secret: cfg.Secret, APIToken: cfg.APIToken, Log: log})
	if err != nil {
		return nil, err
	}
	var own *ownaddr.Checker
	addresses, err := newAddrInfo(cfg, st, log, t, func() { own.Wake() })
	if err != nil {
		return nil, err
	}
	own = ownaddr.New(ownaddr.Options{HTTP: client, Gateway: addresses, Networks: cfg.Clients, Log: log})
	networks := asnet.New(asnet.Options{Dir: cfg.DataDir, HTTP: client, Log: log})
	quiet := silent.New(silent.Options{
		DB: st.DB, Neighbours: neigh.List, Own: neigh.Own, PTR: proxy.LookupPTR, Log: log,
	})
	around = mdnsaddr.New(mdnsaddr.Options{
		Interfaces: quiet.Interfaces, Neighbours: neigh.List, Log: log,
		Found: func(ctx context.Context, macs map[netip.Addr]string) error {
			return devices.Told(ctx, macs, time.Now())
		},
	})
	identities := identify.NewService(identify.Options{
		DB: st.DB, Log: log, Ask: identify.New().Identify, Kind: identifyKind(opt, models),
		// From the table as it is now: the cached one may still have who had the address before.
		Still: func(ctx context.Context, id int64, ips []netip.Addr) ([]netip.Addr, error) {
			neighbours.Refresh()
			return devices.StillAt(ctx, id, ips)
		},
		Vendor: oui.Vendor, Interfaces: quiet.Interfaces,
		Listen: func(ctx context.Context, index int, heard func(string, identify.DHCP)) error {
			return dhcpseen.Listen(ctx, index, func(r dhcpseen.Request) {
				heard(r.MAC, identify.DHCP{Hostname: r.Hostname, VendorClass: r.VendorClass, Params: r.Params})
			})
		},
	})
	updates := update.New(update.Options{DB: st.DB, HTTP: client, Version: version.String(), Log: log})
	return &app{
		proxy: proxy, incidents: tracker,
		background: []func(context.Context){
			f.Run, devices.Run, queries.Run, tracker.Run, engine.Run, models.Run, addresses.Run, prober.Run,
			earlier.Run, updates.Run, own.Run, quiet.Run, around.Run, devices.RunPrune, devices.RunAlike,
			networks.Run, identities.Run,
		},
		statistics: stats.New(stats.Options{DB: st.DB, Take: proxy.TakeCounters, Log: log}).Run,
		handler: httpapi.New(httpapi.Options{
			Log: log, Dist: web.Dist(), DB: st.DB, Auth: login, Filter: f, Lists: manager, Devices: devices,
			Silent: quiet, Incidents: tracker, Behaviour: engine, DNSConf: conf, Proxy: proxy, DNSSEC: prober.State, DNS: proxy.Stats,
			Dropped: queries.Dropped, SyncLog: queries.Sync, Model: models.State, AddrInfo: addresses, OwnAddr: own.State,
			Networks: networks,
			Identify: identities,
			Update:   updates,
			Installer: update.NewInstaller(update.InstallOptions{
				Checker: updates, Database: filepath.Join(cfg.DataDir, store.FileName), Script: update.Script,
			}),
			Redirect: redirects, Detection: tests,
			APIAccess: cfg.APIToken != "",
			Version:   version.String(), StartedAt: time.Now(), Logs: ring, Activity: proxy.Activity,
			Backup: backup.New(backup.Options{
				DB: st.DB, Log: log, Lists: manager, DNSConf: conf, Devices: devices, Behaviour: engine, Incidents: tracker,
				Updates: updates, Identify: identities,
			}),
		}),
	}, nil
}

// identifyKind has the model guess what a device is, nil without the one that rates o's signals.
func identifyKind(
	o behaviour.Options, models *llm.Service,
) func(ctx context.Context, vendor string, e identify.Evidence) (string, error) {
	if o.DeviceKind == nil {
		return nil
	}
	return func(ctx context.Context, vendor string, e identify.Evidence) (string, error) {
		in := llm.IdentifyInput{Vendor: vendor, Name: e.Name, Services: e.Services, TopDomains: e.Domains}
		for _, c := range e.Claims {
			in.Claims = append(in.Claims, c.Source+": "+strings.Join([]string{c.Maker, c.Model, c.Name}, " "))
		}
		for _, p := range e.Ports {
			in.Ports = append(in.Ports, fmt.Sprintf("%d %s", p.Port, p.Service))
		}
		for _, h := range e.Hints {
			in.Hints = append(in.Hints, h.Hint)
		}
		if e.DHCP != nil {
			in.DHCPHostname, in.DHCPClass = e.DHCP.Hostname, e.DHCP.VendorClass
		}
		kind, err := models.Identify(ctx, in)
		if errors.Is(err, llm.ErrNotAsked) {
			err = fmt.Errorf("%w: %w", identify.ErrNotAsked, err)
		}
		return kind, err
	}
}

// safeSearch turns the policies' choices into the names the proxy redirects and blocks. Every policy stays in it, also
// one with nothing on: the proxy gives a policy it does not know the default one's.
func safeSearch(by map[int64]safesearch.Choice) map[int64]dnsproxy.SafeSearch {
	out := make(map[int64]dnsproxy.SafeSearch, len(by))
	for policy, c := range by {
		out[policy] = dnsproxy.SafeSearch{
			Redirect: safesearch.Redirects(c), Block: safesearch.Blocked(c), Search: c.Search,
		}
	}
	return out
}

// newAddrInfo reaches the address gateway through t.
func newAddrInfo(
	cfg config.Config, st *store.Store, log *slog.Logger, t http.RoundTripper, keyChanged func(),
) (*addrinfo.Service, error) {
	return addrinfo.New(addrinfo.Options{
		DB: st.DB, Log: log, URL: cfg.AddrInfoURL, Key: auth.DeriveKey(cfg.Secret, "addr-info-key"),
		KeyChanged: keyChanged,
		HTTP: &http.Client{
			Transport: t, Timeout: addrInfoTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	})
}

func proxyRoutes(rs []lists.Route) []dnsproxy.Route {
	out := make([]dnsproxy.Route, 0, len(rs))
	for _, r := range rs {
		p := dnsproxy.Route{ID: r.ID, Domains: r.Domains, Lists: r.Lists}
		for _, u := range r.Upstreams {
			p.Upstreams = append(p.Upstreams, u.Upstream)
		}
		out = append(out, p)
	}
	return out
}

// newDNSConf hands the owner's DNS settings to whoever they are for.
func newDNSConf(
	cfg config.Config, st *store.Store, log *slog.Logger, proxy *dnsproxy.Server, prober *dnsproxy.Prober,
	queries *querylog.Log, engine *behaviour.Engine, devices *device.Devices,
) *dnsconf.Conf {
	return dnsconf.New(dnsconf.Options{
		DB: st.DB, Log: log, CacheSize: cfg.CacheSize, Upstreams: cfg.Upstreams,
		OnUpstreams: func(ups []dnsproxy.Upstream) {
			proxy.SetUpstreams(ups)
			prober.SetUpstreams(ups)
		},
		OnSettings: func(s dnsconf.Settings) {
			proxy.SetRateLimit(s.RateLimit, s.RateLimitExempt)
			proxy.SetCache(dnsproxy.CacheOptions{
				Size: s.CacheSize, MinTTL: s.CacheMinTTL, MaxTTL: s.CacheMaxTTL, Optimistic: s.CacheOptimistic,
			})
			proxy.SetRebindProtection(s.RebindProtection)
			queries.SetKeep(s.KeepQueries, s.KeepHistory)
			engine.SetKeepSignals(s.KeepHistory)
			devices.SetKeep(max(s.KeepQueries, s.KeepHistory))
		},
		OnPause: proxy.SetPause,
		OnRewrites: func(rs []dnsconf.Rewrite) {
			out := make([]dnsproxy.Rewrite, 0, len(rs))
			for _, r := range rs {
				out = append(out, dnsproxy.Rewrite{Domain: r.Domain, Answer: r.Answer})
			}
			proxy.SetRewrites(out)
		},
	})
}

// addModels gives the engine the models whose keys are set, reached through t. An unknown model is an error, a missing
// key is not.
func addModels(o *behaviour.Options, cfg config.Config, t http.RoundTripper) (*llm.Service, error) {
	conf := llmwire.Config{Logger: o.Log, HTTPClient: &http.Client{
		Transport: t,
		// llmwire asks for this: a redirect would take the key to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	client, err := llm.FromEnv(cfg.LLMModel, conf)
	if err != nil {
		return nil, fmt.Errorf("BACKEND_LLM_MODEL: %w", err)
	}
	textClient, err := llm.FromEnv(cfg.LLMTextModel, conf)
	if err != nil {
		return nil, fmt.Errorf("BACKEND_LLM_TEXT_MODEL: %w", err)
	}
	s := llm.New(llm.Options{
		DB: o.DB, Log: o.Log, Client: client, Model: cfg.LLMModel, TextClient: textClient, TextModel: cfg.LLMTextModel,
		DailyCalls: cfg.LLMDailyCalls, DailyTokens: cfg.LLMDailyTokens,
	})
	if client != nil {
		o.Verdict = func(ctx context.Context, in behaviour.VerdictInput) (string, error) {
			return s.Verdict(ctx, llm.VerdictInput(in))
		}
		o.DeviceKind = func(ctx context.Context, in behaviour.KindInput) (string, error) {
			return s.DeviceKind(ctx, llm.KindInput(in))
		}
	}
	if textClient != nil {
		o.Explain = func(ctx context.Context, in behaviour.ExplainInput) (string, error) {
			signals := make([]llm.ExplainSignal, 0, len(in.Signals))
			for _, sig := range in.Signals {
				signals = append(signals, llm.ExplainSignal(sig))
			}
			return s.Explain(ctx, llm.ExplainInput{Vendor: in.Vendor, DeviceKind: in.DeviceKind, Signals: signals})
		}
		o.Summarise = func(ctx context.Context, facts behaviour.SummaryFacts) (string, error) {
			return s.Summarise(ctx, llm.SummaryFacts(facts))
		}
	}
	return s, nil
}

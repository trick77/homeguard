// Command homeguard is the server: the filtering DNS proxy, the JSON API and the embedded UI.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/trick77/ship/kit/auth"
	"github.com/trick77/ship/kit/env"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/homeguard/internal/authn"
	"github.com/trick77/homeguard/internal/behaviour"
	"github.com/trick77/homeguard/internal/config"
	"github.com/trick77/homeguard/internal/device"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/httpapi"
	"github.com/trick77/homeguard/internal/incident"
	"github.com/trick77/homeguard/internal/lists"
	"github.com/trick77/homeguard/internal/neigh"
	"github.com/trick77/homeguard/internal/querylog"
	"github.com/trick77/homeguard/internal/rdap"
	"github.com/trick77/homeguard/internal/store"
	"github.com/trick77/homeguard/web"
)

const (
	// shutdownTimeout lets in-flight requests finish on SIGTERM.
	shutdownTimeout = 5 * time.Second
	reloadTimeout   = 30 * time.Second
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		addr := env.New(os.Getenv).String("BACKEND_ADDR", config.DefaultAddr)
		os.Exit(httpx.Healthcheck(httpx.LocalURL(addr, "/healthz")))
	}
	// A bad BACKEND_LOG_LEVEL fails boot instead of logging at info.
	log, err := logging.Setup(logging.Options{Level: os.Getenv("BACKEND_LOG_LEVEL"), LevelVar: "BACKEND_LOG_LEVEL"})
	if err == nil {
		err = serve(log)
	}
	if err != nil {
		slog.Error("fatal", logging.Err(err))
		os.Exit(1)
	}
}

func serve(log *slog.Logger) (err error) {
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

	a, err := wire(ctx, cfg, st, log)
	if err != nil {
		return err
	}

	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", cfg.DNSAddr)
	if err != nil {
		return err
	}
	l, err := lc.Listen(ctx, "tcp", cfg.DNSAddr)
	if err != nil {
		_ = pc.Close()
		return err
	}
	dnsErr := make(chan error, 1)
	wg.Go(func() {
		// A server without its DNS side is down: stop, the container runtime starts it again.
		dnsErr <- a.proxy.Run(ctx, pc, l)
		cancel()
	})
	for _, runner := range a.background {
		wg.Go(func() { runner(ctx) })
	}

	log.Info("starting homeguard", "version", version.String(), "addr", cfg.Addr, "dns_addr", cfg.DNSAddr)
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
	background []func(context.Context)
	handler    http.Handler
}

func wire(ctx context.Context, cfg config.Config, st *store.Store, log *slog.Logger) (*app, error) {
	// Filter and manager need each other, as do the proxy and the recorders, which name devices through it, and the
	// devices and the engine. The closures are first called by the goroutines serve starts, when all of it is set.
	var (
		manager  *lists.Manager
		recorder event.Recorder
		engine   *behaviour.Engine
	)
	client := &http.Client{}
	f := filter.New(filter.Options{
		Dir: cfg.DataDir, Refresh: cfg.Refresh, Client: client, Log: log,
		OnUpdate: func(s filter.ListState) { manager.Updated(s) },
	})
	manager = lists.New(lists.Options{DB: st.DB, Filter: f, Log: log})
	proxy := dnsproxy.New(dnsproxy.Options{
		Upstreams: cfg.Upstreams, Local: cfg.Local, Clients: cfg.Clients, CacheSize: cfg.CacheSize,
		Matcher: f, Recorder: event.Func(func(e event.Event) { recorder.Record(e) }), Log: log,
	})
	// The lists' hosts are looked up through the proxy itself, which needs the filter first.
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Resolver: proxy.Resolver()}).DialContext
	client.Transport = t

	devices := device.New(device.Options{
		DB: st.DB, MAC: neigh.New().Lookup, PTR: proxy.LookupPTR, Log: log,
		Merged: func(from, to int64) { engine.Forget(from, to) },
	})
	queries := querylog.New(querylog.Options{DB: st.DB, Device: devices.Resolve, Log: log})
	tracker, err := incident.New(incident.Options{
		DB: st.DB, Log: log, Device: devices.Resolve, Key: auth.DeriveKey(cfg.Secret, "channel-urls"),
		Refresh: cfg.Refresh,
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
	registry := &rdap.Client{HTTP: client} // it copies client: only after the transport is set
	engine = behaviour.New(behaviour.Options{
		DB: st.DB, Log: log, Device: devices.Resolve, OpenIncident: tracker.OpenBehaviour, Digest: tracker.Digest,
		Registered: registry.Registered, Local: cfg.Local.Domains,
	})
	recorder = event.Multi(queries, tracker, engine)

	if err := manager.Start(ctx, lists.Seed{Lists: cfg.Lists, Allow: cfg.Allow, Block: cfg.Block}); err != nil {
		return nil, err
	}
	signIn, err := authn.New(ctx, authn.Options{Store: st, Secret: cfg.Secret, Log: log})
	if err != nil {
		return nil, err
	}
	return &app{
		proxy:      proxy,
		background: []func(context.Context){f.Run, devices.Run, queries.Run, tracker.Run, engine.Run},
		handler: httpapi.New(httpapi.Options{
			Log: log, Dist: web.Dist(), DB: st.DB, Auth: signIn, Filter: f, Lists: manager, Incidents: tracker,
			Behaviour: engine, Upstreams: cfg.Upstreams, DNS: proxy.Stats, Dropped: queries.Dropped,
			Version: version.String(), StartedAt: time.Now(),
		}),
	}, nil
}

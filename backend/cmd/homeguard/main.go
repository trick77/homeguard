// Command homeguard is the server: the filtering DNS proxy, the JSON API and the embedded UI.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/trick77/ship/kit/env"
	"github.com/trick77/ship/kit/httpx"
	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/version"

	"github.com/trick77/homeguard/internal/config"
	"github.com/trick77/homeguard/internal/dnsproxy"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/httpapi"
	"github.com/trick77/homeguard/web"
)

// shutdownTimeout lets in-flight requests finish on SIGTERM.
const shutdownTimeout = 5 * time.Second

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

func serve(log *slog.Logger) error {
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
	defer cancel()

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

	client := &http.Client{}
	f := filter.New(filter.Options{Dir: cfg.DataDir, Refresh: cfg.Refresh, Client: client, Log: log})
	f.SetRules(cfg.Allow, cfg.Block)
	specs := make([]filter.ListSpec, 0, len(cfg.Lists))
	for i, u := range cfg.Lists {
		specs = append(specs, filter.ListSpec{ID: int64(i + 1), URL: u, Class: filter.Ads})
	}
	f.SetLists(specs)
	if len(cfg.Lists) == 0 {
		log.Warn("BACKEND_BLOCKLISTS is empty: only BACKEND_BLOCK is blocked")
	}
	proxy := dnsproxy.New(dnsproxy.Options{
		Upstreams: cfg.Upstreams, Local: cfg.Local, Clients: cfg.Clients, CacheSize: cfg.CacheSize,
		Matcher: f, Log: log,
	})
	// The lists' hosts are looked up through the proxy itself, which needs the filter first.
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Resolver: proxy.Resolver()}).DialContext
	client.Transport = t
	dnsErr := make(chan error, 1)
	go func() {
		// A server without its DNS side is down: stop, the container runtime starts it again.
		dnsErr <- proxy.Run(ctx, pc, l)
		cancel()
	}()
	go f.Run(ctx)

	log.Info("starting homeguard", "version", version.String(), "addr", cfg.Addr, "dns_addr", cfg.DNSAddr)
	srv := httpx.NewServer(cfg.Addr, httpapi.New(httpapi.Options{
		Log: log, Dist: web.Dist(), StartedAt: time.Now(), Stats: proxy.Stats, Filter: f,
	}))
	if err := httpx.Serve(ctx, srv, shutdownTimeout); err != nil {
		return err
	}
	if err := <-dnsErr; err != nil {
		return fmt.Errorf("dns: %w", err)
	}
	return nil
}

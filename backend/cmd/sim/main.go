// Command sim runs homeguard against a home network that does not exist: simulated devices, a fake upstream and fake
// block lists, a week of history, and traffic that sets off the detections. Nothing leaves the machine.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/trick77/ship/kit/httpx"
	kitrun "github.com/trick77/ship/kit/run"

	"github.com/trick77/homeguard/internal/sim/fakenet"
	"github.com/trick77/homeguard/internal/sim/seed"
	"github.com/trick77/homeguard/internal/sim/traffic"
	"github.com/trick77/homeguard/internal/sim/world"
	"github.com/trick77/homeguard/internal/store"
)

const (
	// markerName is the file of a directory that was seeded to the end. It holds the secret key.
	markerName = ".sim"
	// seedingName is the empty file of one that is being seeded or deleted. Either makes a directory the simulator's
	// own, to be deleted at will.
	seedingName = ".sim-seeding"
	// lockSuffix is added to the directory's path for the file that is locked while a simulator uses it.
	lockSuffix  = ".lock"
	secretBytes = 48

	// stopTimeout is how long homeguard gets to stop before it is killed.
	stopTimeout       = 10 * time.Second
	readHeaderTimeout = 10 * time.Second
)

const usage = `Runs homeguard on a simulated home network and sends traffic until Ctrl-C. Linux only.
Starts a fake upstream and a list server, seeds a database with a week of history, starts homeguard on them and sets
it up: password, one ads and one threat list, a notification channel that prints here. No model, no registry lookups.

Scenarios:
  ads              names of the ads list: blocked, no incident
  threat           a name of the threat list: an incident and a notification
  new_destination  a sensor asks for an unknown domain, once: a signal
  nx_burst         a laptop asks for many names that do not exist: a signal
  lookup_data      a laptop sends data in names: a signal, with nx_burst an incident
  beacon           a TV asks for one name in a rhythm: a signal after a good 2 hours
  flood            a laptop asks 400000 questions within seconds: the query log drops entries

The data directory is locked with a file next to it, <directory>.lock: a second simulator on it stops with an error.

Flags:
`

// config is what the flags say.
type config struct {
	seed      int64
	devices   int
	data      string
	keep      bool
	homeguard string
	http      string
	dnsPort   string
	lists     string
	password  string
	rate      float64
	scenarios []string
	duration  time.Duration
}

func main() {
	cfg, err := parseFlags(os.Args[1:], os.Stdout)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err == nil {
		stopOnHangup()
		ctx, stop := kitrun.Context(context.Background())
		err = run(ctx, cfg, os.Stdout, os.Stderr)
		stop()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sim:", err)
		os.Exit(1)
	}
}

// stopOnHangup makes the end of the terminal a shutdown signal like Ctrl-C, unless nohup made the process ignore it.
func stopOnHangup() {
	if !signal.Ignored(syscall.SIGHUP) {
		kitrun.Signals = append(kitrun.Signals, syscall.SIGHUP)
	}
}

// parseFlags reads the command line. For -h it writes the usage to help and returns flag.ErrHelp.
func parseFlags(args []string, help io.Writer) (config, error) {
	var (
		cfg            config
		dns, scenarios string
	)
	flags := flag.NewFlagSet("sim", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // the caller prints the error
	flags.Int64Var(&cfg.seed, "seed", 1, "`number` the devices and names are made from")
	flags.IntVar(&cfg.devices, "devices", 12, "`number` of IPv4 devices, 4 to 200; one more at ::1 if the host has IPv6")
	flags.StringVar(&cfg.data, "data", "data/sim", "data `directory`, deleted and seeded anew at every start")
	flags.BoolVar(&cfg.keep, "keep", false,
		"go on with the data of the last run, seeded anew if there is none or its seeding was cut short;\n"+
			"give the same -seed, -devices, -lists and -password")
	flags.StringVar(&cfg.homeguard, "homeguard", "../bin/homeguard", "`path` of the homeguard binary")
	flags.StringVar(&cfg.http, "http", "127.0.0.1:8080", "`address` of homeguard's UI and API")
	flags.StringVar(&dns, "dns", ":5354", "`:port` of homeguard's DNS, on all addresses")
	flags.StringVar(&cfg.lists, "lists", "127.0.0.1:8081", "`address` of the list and notification server")
	flags.StringVar(&cfg.password, "password", "simulator-password", "`password` of the UI, at least 10 characters")
	flags.Float64Var(&cfg.rate, "rate", 1, "`speed` of the everyday traffic; the scenarios keep their own")
	flags.StringVar(&scenarios, "scenarios", "",
		"comma-separated `names`, all or none (default all but flood)")
	flags.DurationVar(&cfg.duration, "duration", 0, "how long to send traffic, 0 for until Ctrl-C")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(help, usage)
			flags.SetOutput(help)
			flags.PrintDefaults()
		}
		return config{}, err
	}
	if flags.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if cfg.rate <= 0 {
		return config{}, errors.New("-rate must be more than 0")
	}
	if cfg.duration < 0 {
		return config{}, errors.New("-duration must not be negative")
	}
	for name, addr := range map[string]string{"http": cfg.http, "lists": cfg.lists} {
		if _, _, err := splitAddr(addr); err != nil {
			return config{}, fmt.Errorf("-%s: %w", name, err)
		}
	}
	host, port, err := splitAddr(dns)
	if err != nil {
		return config{}, fmt.Errorf("-dns: %w", err)
	}
	if host != "" {
		return config{}, fmt.Errorf("-dns: %q has a host, want :port, the devices need every loopback address", dns)
	}
	cfg.dnsPort = port
	if cfg.scenarios, err = traffic.ParseScenarios(scenarios); err != nil {
		return config{}, fmt.Errorf("-scenarios: %w", err)
	}
	return cfg, nil
}

// splitAddr splits a listen address. Port 0 is refused: nobody would learn the port.
func splitAddr(addr string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(addr)
	if err != nil {
		return "", "", err
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", "", fmt.Errorf("%q has no port from 1 to 65535", addr)
	}
	return host, port, nil
}

// run is the simulator, from the empty directory to the last question. It returns nil when ctx ends it.
func run(ctx context.Context, cfg config, stdout, stderr io.Writer) error {
	if err := simulate(ctx, cfg, &printer{w: stdout}, stderr); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

func simulate(ctx context.Context, cfg config, out *printer, stderr io.Writer) error {
	w, err := world.New(cfg.seed, cfg.devices)
	if err != nil {
		return err
	}
	if err := traffic.Probe(w.Devices[0].Addr); err != nil {
		return fmt.Errorf("simulated clients need to send from arbitrary 127.0.0.0/8 addresses, "+
			"which only Linux allows without setting them up: %w", err)
	}
	if err := traffic.Probe(netip.IPv6Loopback()); err != nil {
		out.printf("this host has no IPv6 loopback, the IPv6 device is left out")
		w.V6 = nil
	}

	// All that can be in the way is found before the old data goes.
	binary, err := exec.LookPath(cfg.homeguard)
	if err != nil {
		return fmt.Errorf("no homeguard binary, run `make build` or `make sim` in the repository: %w", err)
	}
	if err := checkFree(ctx, cfg.http); err != nil {
		return fmt.Errorf("-http: %w", err)
	}
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", cfg.lists)
	if err != nil {
		return fmt.Errorf("-lists: %w", err)
	}
	defer func() { _ = listener.Close() }() // closed already once the server ran
	if err := checkDNSFree(ctx, ":"+cfg.dnsPort); err != nil {
		return fmt.Errorf("-dns: %w", err)
	}

	data, err := filepath.Abs(cfg.data)
	if err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	key, unlock, err := prepareData(ctx, data, cfg.keep, w, time.Now())
	if err != nil {
		return err
	}
	defer unlock()

	upstream, err := fakenet.ListenUpstream(w, "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer func() { _ = upstream.Close() }()

	// Ends when the caller's does, and with a cause when one of the servers does.
	ctx, fail := context.WithCancelCause(ctx)
	defer fail(nil)
	srv := &http.Server{
		Handler:           fakenet.Handler(w, func(message string) { out.printf("notification received: %s", message) }),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	go func() {
		if err := srv.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			fail(fmt.Errorf("list server: %w", err))
		}
	}()
	defer func() { _ = srv.Close() }()

	stop, err := startHomeguard(ctx, binary, childEnv(cfg, data, key, upstream.Addr()), stderr, fail)
	if err != nil {
		return err
	}
	defer stop()

	c, err := newClient(httpx.LocalURL(cfg.http, ""))
	if err != nil {
		return err
	}
	if err := c.setUpWhenReady(ctx, cfg.password, httpx.LocalURL(cfg.lists, ""), out.printf); err != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return fmt.Errorf("set homeguard up: %w", err)
	}
	out.printf("%s", summary(cfg, w))

	trafficCtx := ctx
	if cfg.duration > 0 {
		var cancel context.CancelFunc
		trafficCtx, cancel = context.WithTimeout(ctx, cfg.duration)
		defer cancel()
	}
	if err := traffic.Run(trafficCtx, traffic.Options{
		World:     w,
		Asker:     traffic.NewAsker("127.0.0.1:"+cfg.dnsPort, "[::1]:"+cfg.dnsPort),
		Scenarios: cfg.scenarios,
		Rate:      cfg.rate,
		Seed:      cfg.seed,
		Logf: func(format string, args ...any) {
			out.printf("%s %s", time.Now().Format(time.TimeOnly), fmt.Sprintf(format, args...))
		},
	}); err != nil {
		return err
	}
	return context.Cause(ctx) // nil after -duration
}

// summary tells where homeguard is and what is about to happen.
func summary(cfg config, w *world.World) string {
	scenarios := "none"
	if len(cfg.scenarios) > 0 {
		scenarios = strings.Join(cfg.scenarios, ", ")
	}
	return fmt.Sprintf(`
UI:         %s
Password:   %s
DNS:        127.0.0.1:%s
Devices:    %d
Scenarios:  %s
Ctrl-C stops everything.
`, strings.TrimSuffix(httpx.LocalURL(cfg.http, ""), "/"), cfg.password, cfg.dnsPort, len(w.All()), scenarios)
}

// checkFree fails when something listens on addr: setting up another homeguard there would change it.
func checkFree(ctx context.Context, addr string) error {
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return l.Close()
}

// checkDNSFree fails when something has addr for UDP or TCP.
func checkDNSFree(ctx context.Context, addr string) error {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return err
	}
	if err := pc.Close(); err != nil {
		return err
	}
	return checkFree(ctx, addr)
}

// lockData makes this simulator the only one to use dir until unlock, or fails when another one does. The lock is a
// file next to dir, which is deleted and made anew itself, and stays behind. It goes with the process, however that
// ends.
func lockData(dir string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	f, err := os.OpenFile(dir+lockSuffix, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the owner names the directory
	if err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%s is in use by a running simulator", dir)
		}
		return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
	}
	return func() { _ = f.Close() }, nil
}

// prepareData makes dir a data directory seeded with w, or with keep leaves an earlier one as it is. It returns the
// secret key of the directory, which is this simulator's alone until unlock. It deletes only what is the simulator's
// own.
func prepareData(
	ctx context.Context, dir string, keep bool, w *world.World, now time.Time,
) (key string, unlock func(), err error) {
	unlock, err = lockData(dir)
	if err != nil {
		return "", nil, err
	}
	if keep {
		key, err = keptKey(dir)
	}
	if err == nil && key == "" {
		key, err = seedData(ctx, dir, w, now)
	}
	if err != nil {
		unlock()
		return "", nil, err
	}
	return key, unlock, nil
}

// keptKey returns the secret key of a directory that was seeded to the end, "" when there is none to go on with.
func keptKey(dir string) (string, error) {
	key, err := os.ReadFile(filepath.Join(dir, markerName)) //nolint:gosec // the owner names the directory
	if err == nil {
		_, err = os.Stat(filepath.Join(dir, store.FileName))
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("data directory: %w", err)
	}
	return string(key), nil
}

// seedData makes dir anew with a database seeded with w and returns its new secret key. Killed at any point, it leaves
// a directory the next run may delete and does not take for a good one.
func seedData(ctx context.Context, dir string, w *world.World, now time.Time) (key string, err error) {
	if err := wipe(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("data directory: %w", err)
	}
	seeding, marker := filepath.Join(dir, seedingName), filepath.Join(dir, markerName)
	if err := os.WriteFile(seeding, nil, 0o600); err != nil {
		return "", fmt.Errorf("data directory: %w", err)
	}
	if err := seed.Write(ctx, filepath.Join(dir, store.FileName), w, now); err != nil {
		return "", errors.Join(err, wipe(dir))
	}
	secret := make([]byte, secretBytes)
	_, _ = rand.Read(secret) // never fails
	key = base64.RawURLEncoding.EncodeToString(secret)
	// Renamed, so that there is never one without its key.
	if err := os.WriteFile(marker+".tmp", []byte(key), 0o600); err != nil {
		return "", fmt.Errorf("data directory: %w", err)
	}
	if err := os.Rename(marker+".tmp", marker); err != nil {
		return "", fmt.Errorf("data directory: %w", err)
	}
	if err := os.Remove(seeding); err != nil {
		return "", fmt.Errorf("data directory: %w", err)
	}
	return key, nil
}

// wipe deletes dir if it is the simulator's own, empty or missing.
func wipe(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("data directory: %w", err)
	}
	if len(entries) > 0 {
		own := slices.ContainsFunc(entries, func(e fs.DirEntry) bool {
			return e.Name() == markerName || e.Name() == seedingName
		})
		if !own {
			return fmt.Errorf("refusing to delete %s: not a simulator directory", dir)
		}
		// What a wipe cut short leaves must be neither kept nor refused: the seeding marker comes first and goes last,
		// the other one goes before the database.
		if err := os.WriteFile(filepath.Join(dir, seedingName), nil, 0o600); err != nil {
			return fmt.Errorf("data directory: %w", err)
		}
		if err := os.RemoveAll(filepath.Join(dir, markerName)); err != nil {
			return fmt.Errorf("data directory: %w", err)
		}
		for _, e := range entries {
			if e.Name() == seedingName {
				continue
			}
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("data directory: %w", err)
			}
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	return nil
}

// childEnv is homeguard's whole environment. Of ours it gets the time zone alone, which the seeded history is in: a
// model's key would send the simulated names to a real model.
func childEnv(cfg config, dataDir, key, upstream string) []string {
	env := []string{
		"BACKEND_ADDR=" + cfg.http,
		"BACKEND_DNS_ADDR=:" + cfg.dnsPort,
		"BACKEND_DATA_DIR=" + dataDir,
		"BACKEND_SECRET_KEY=" + key,
		"BACKEND_UPSTREAMS=" + upstream,
		"BACKEND_LOCAL_UPSTREAM=" + upstream,
		"BACKEND_LOG_LEVEL=info",
	}
	// An empty one counts: it means UTC, none means the host's.
	if tz, ok := os.LookupEnv("TZ"); ok {
		env = append(env, "TZ="+tz)
	}
	return env
}

// startHomeguard runs binary with env and its output on stderr. exited is called with an error when it ends, for
// whatever reason. stop ends it and waits; ctx does not end it, so that it outlives the traffic.
func startHomeguard(
	ctx context.Context, binary string, env []string, stderr io.Writer, exited func(error),
) (stop func(), err error) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	lines := &lineWriter{w: stderr, prefix: "homeguard | "}
	cmd := exec.CommandContext(ctx, binary) //nolint:gosec // the owner names the binary
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = lines, lines
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = stopTimeout
	cmd.SysProcAttr = childAttr()
	started, done := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		// The kernel takes the end of the thread that started homeguard for the end of the simulator. So this goroutine
		// keeps its thread, never unlocks it and stays until homeguard is gone.
		runtime.LockOSThread()
		err := cmd.Start()
		started <- err
		if err != nil {
			return
		}
		err = cmd.Wait()
		lines.flush()
		if err != nil {
			exited(fmt.Errorf("homeguard stopped while the simulator was running: %w", err))
			return
		}
		exited(errors.New("homeguard stopped while the simulator was running"))
	}()
	if err := <-started; err != nil {
		cancel()
		return nil, fmt.Errorf("start homeguard: %w", err)
	}
	return func() {
		cancel()
		<-done
	}, nil
}

// printer writes whole lines, from several goroutines at once.
type printer struct {
	mu sync.Mutex
	w  io.Writer
}

func (p *printer) printf(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, _ = fmt.Fprintf(p.w, format+"\n", args...)
}

// lineWriter passes on whole lines, each behind prefix. It is not safe for concurrent use.
type lineWriter struct {
	w      io.Writer
	prefix string
	rest   []byte // of a line that has not ended
}

// Write implements io.Writer.
func (l *lineWriter) Write(p []byte) (int, error) {
	l.rest = append(l.rest, p...)
	for {
		line, rest, ended := bytes.Cut(l.rest, []byte("\n"))
		if !ended {
			return len(p), nil
		}
		l.line(line)
		l.rest = rest
	}
}

// flush passes on a last line without an end.
func (l *lineWriter) flush() {
	if len(l.rest) > 0 {
		l.line(l.rest)
		l.rest = nil
	}
}

func (l *lineWriter) line(line []byte) {
	_, _ = fmt.Fprintf(l.w, "%s%s\n", l.prefix, line)
}

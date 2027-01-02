// Command sim runs homeguard against a home network that does not exist: simulated devices, a fake upstream and fake
// block lists, a week of history, and traffic that sets off the detections. All of it runs in a network namespace
// without a route out, so nothing leaves the machine.
//
// It is two processes. The outer one opens the UI's port on the host and starts the inner one, the same program, in the
// namespace, which does everything else.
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
	"github.com/trick77/homeguard/internal/sim/lan"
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

	// insideHTTP and insideLists are where homeguard's UI and the list and notification server listen in the namespace,
	// where nothing else can have the port.
	insideHTTP  = "127.0.0.1:3080"
	insideLists = "127.0.0.1:8081"
	listsURL    = "http://" + insideLists
	// insideUpstream is fixed too: homeguard keeps its upstreams in the database, and -keep has to find this one again.
	insideUpstream = "127.0.0.1:5300"
	// insideRoute is the resolver of the DNS route, on another address: that is what tells two operators apart.
	insideRoute = "127.0.0.2:853"

	// uiListenerFD is the descriptor of the listener the inner process inherits.
	uiListenerFD = 3
)

const usage = `Runs homeguard on a simulated home network and sends traffic until Ctrl-C.
Needs Linux with IPv6 and unprivileged user namespaces, and ip of iproute2, but no root.

The network is 192.168.1.0/24 and fd7a:6c61:6e00:1::/64 in a network namespace of its own. Every device has its
addresses and its MAC address there, homeguard is the router's address. The namespace has no route out: nothing leaves
the machine, and only the UI can be reached from the host.

Starts a fake upstream and a list server, seeds a database with a week of history, starts homeguard on them and sets
it up: password, one list each of ads, threats, encrypted DNS and search engines, a notification channel that prints
here, a profile Kids with Safe Search and "DNS stays here" for one device, a DNS route that has an encrypted resolver
of its own asked for some domains of the laptop's. No model, no registry lookups.

Scenarios:
  ads              names of the ads list: blocked, no incident
  threat           a name of the threat list: an incident and a notification
  new_destination  a sensor asks for an unknown domain, once: a signal
  nx_burst         a laptop asks for many names that do not exist: a signal
  domain_burst     the phone asks for 200 domains within seconds, far more than it usually does: a signal
  lookup_data      a laptop sends data in names: a signal, with nx_burst an incident
  beacon           a TV asks for one name in a rhythm: a signal after a good 2 hours, with freeze an incident
  rotate           the phone takes a new temporary IPv6 address again and again: the same device
  guest            a phone joins after 3 minutes: a new device, learning
  safe_search      the device of the profile Kids asks search engines and YouTube: safe search answers, some blocked
  lookback         the threat list learns a domain a device asked for last week: an incident, once per database
  freeze           the TV is frozen, then asks for a new domain: refused, a signal; with safe_search or listed from 7
                   devices on
  ban              a device in no other scenario is banned: refused all it asks, a listed threat is still an incident;
                   left out in a small home
  bypass           the phone looks up iCloud Private Relay: no signal; the device of the profile Kids another resolver:
                   refused, a signal
  listed           the device of the profile Kids and the phone ask for a resolver and a search engine only the lists
                   know: refused for the first, answered for the phone, no signal
  service          the device of the profile Kids asks for a service its profile blocks: refused, no signal
  vpn              a laptop looks up what the app of a VPN service talks to: a signal, in no incident
  rebind           the laptop asks for a public name that leads to the router: refused, no signal
  border           a laptop and the device of the profile Kids ask from an address of another router's network, whose MAC
                   nobody knows: the first is recognised within a minute or so, the second only suggested. A computer
                   that does not tell its addresses is suggested after 10 minutes, by what it looks up
  twins            three access points report one name, and so do two watches: told apart by the end of their MAC, one
                   watch is suggested to be the other after 10 minutes
  unnamed          two devices the router has no name for: one looks up what only a game console does and is headed with
                   what it probably is, of the other nothing can be told. None is asked, their addresses are this host's
  flood            a laptop asks 400000 questions within seconds: the rate limit drops most, the overview says so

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
	password  string
	rate      float64
	scenarios []string
	rotate    time.Duration
	duration  time.Duration
}

func main() {
	cfg, err := parseFlags(os.Args[1:], os.Stdout)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	exitCode := 0
	if err == nil {
		stopOnHangup()
		ctx, stop := kitrun.Context(context.Background())
		if lan.Inside() {
			err = runInside(ctx, cfg, os.Stdout, os.Stderr)
		} else {
			exitCode, err = runOutside(ctx, cfg, os.Args[1:], lan.Available)
		}
		stop()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sim:", err)
		exitCode = 1
	}
	os.Exit(exitCode)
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
		cfg       config
		scenarios string
	)
	flags := flag.NewFlagSet("sim", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // the caller prints the error
	flags.Int64Var(&cfg.seed, "seed", 1, "`number` the devices and names are made from")
	flags.IntVar(&cfg.devices, "devices", 12, "`number` of devices, 4 to 200, without the guest")
	flags.StringVar(&cfg.data, "data", "data/sim", "data `directory`, deleted and seeded anew at every start")
	flags.BoolVar(&cfg.keep, "keep", false,
		"go on with the data of the last run, seeded anew if there is none or its seeding was cut short;\n"+
			"give the same -seed, -devices and -password; a guest that joined then is known already")
	flags.StringVar(&cfg.homeguard, "homeguard", "../bin/homeguard", "`path` of the homeguard binary")
	flags.StringVar(&cfg.http, "http", "127.0.0.1:3080", "`address` of homeguard's UI and API on this host")
	flags.StringVar(&cfg.password, "password", "simulator-password", "`password` of the UI, at least 10 characters")
	flags.Float64Var(&cfg.rate, "rate", 1, "`speed` of the everyday traffic; the scenarios keep their own;\n"+
		"above about 2 the everyday traffic itself may look like a detection")
	flags.StringVar(&scenarios, "scenarios", "",
		"comma-separated `names`, all or none (default all but flood)")
	flags.DurationVar(&cfg.rotate, "rotate", 10*time.Minute,
		"how often the phone takes a new temporary IPv6 address; real devices do it once a day")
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
	if cfg.rotate <= 0 {
		return config{}, errors.New("-rotate must be more than 0")
	}
	if err := checkAddr(cfg.http); err != nil {
		return config{}, fmt.Errorf("-http: %w", err)
	}
	var err error
	if cfg.scenarios, err = traffic.ParseScenarios(scenarios); err != nil {
		return config{}, fmt.Errorf("-scenarios: %w", err)
	}
	return cfg, nil
}

// checkAddr checks a listen address. Port 0 is refused: nobody would learn the port.
func checkAddr(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("%q has no port from 1 to 65535", addr)
	}
	return nil
}

// runOutside is the outer process: it finds what is in the way on this host, opens the UI's port and runs the simulator
// with args in the namespace. It returns the exit code of that one, which has told its errors itself. available is
// lan.Available. It leaves the data directory alone.
func runOutside(ctx context.Context, cfg config, args []string, available func() error) (exitCode int, err error) {
	if err := available(); err != nil {
		return 0, fmt.Errorf("the simulated LAN needs Linux with IPv6, unprivileged user namespaces and iproute2: %w", err)
	}
	if _, err := findHomeguard(cfg.homeguard); err != nil {
		return 0, err
	}
	// Here, a socket stays in the namespace it was made in. Only the inner process accepts on it.
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", cfg.http)
	if err != nil {
		return 0, fmt.Errorf("-http: %w", err)
	}
	defer func() { _ = l.Close() }()
	f, err := l.(*net.TCPListener).File()
	if err != nil {
		return 0, fmt.Errorf("-http: %w", err)
	}
	defer func() { _ = f.Close() }()
	return lan.Reexec(ctx, args, os.Environ(), []*os.File{f})
}

// findHomeguard returns the absolute path of the binary.
func findHomeguard(path string) (string, error) {
	binary, err := exec.LookPath(path)
	if err == nil {
		binary, err = filepath.Abs(binary)
	}
	if err != nil {
		return "", fmt.Errorf("no homeguard binary, run `make build` or `make sim` in the repository: %w", err)
	}
	return binary, nil
}

// runInside is the inner process: the simulator, from the empty directory to the last question. It returns nil when ctx
// ends it.
func runInside(ctx context.Context, cfg config, stdout, stderr io.Writer) error {
	if err := simulate(ctx, cfg, &printer{w: stdout}, stderr); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// inheritedListener returns the UI's listener that the outer process opened.
func inheritedListener() (net.Listener, error) {
	f := os.NewFile(uiListenerFD, "UI listener")
	defer func() { _ = f.Close() }() // the listener has a copy
	l, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("inherited UI listener: %w", err)
	}
	return l, nil
}

// lanHosts returns the addresses the devices of w have at the start. The guest has none before it joins.
func lanHosts(w *world.World) []lan.Host {
	var hosts []lan.Host
	for _, d := range w.All() {
		addrs := d.Addrs()
		if d.Apple {
			addrs = append(addrs, d.Temp(seed.TodayTemp))
		}
		for _, addr := range addrs {
			hosts = append(hosts, lan.Host{Addr: addr, MAC: d.MAC})
		}
	}
	for _, d := range slices.Concat(w.Twins, world.Unnamed) {
		hosts = append(hosts, lan.Host{Addr: d.V4, MAC: d.MAC})
	}
	return append(hosts, lan.Host{Addr: world.Silent.V4, MAC: world.Silent.MAC})
}

// keepOnline has the router hear from world.Silent until ctx ends: nothing else does, and an old entry of the neighbour
// table does not count as online.
func keepOnline(ctx context.Context, network *lan.LAN, fail func(error)) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if err := network.AddNeighbour(ctx, world.Silent.V4, world.Silent.MAC); err != nil && ctx.Err() == nil {
			fail(err)
			return
		}
	}
}

func simulate(ctx context.Context, cfg config, out *printer, stderr io.Writer) error {
	ui, err := inheritedListener()
	if err != nil {
		return err
	}
	defer func() { _ = ui.Close() }() // closed already once it was forwarded
	w, err := world.New(cfg.seed, cfg.devices)
	if err != nil {
		return err
	}

	// All that can be in the way is found before the old data goes.
	binary, err := findHomeguard(cfg.homeguard)
	if err != nil {
		return err
	}
	network, err := lan.Setup(ctx, []netip.Prefix{
		netip.PrefixFrom(world.Router4, world.Prefix4.Bits()),
		netip.PrefixFrom(world.Router6, world.Prefix6.Bits()),
	}, lanHosts(w))
	if err != nil {
		return err
	}
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", insideLists)
	if err != nil {
		return fmt.Errorf("list server: %w", err)
	}
	defer func() { _ = listener.Close() }() // closed already once the server ran

	data, err := filepath.Abs(cfg.data)
	if err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	key, unlock, err := prepareData(ctx, data, cfg.keep, w, time.Now())
	if err != nil {
		return err
	}
	defer unlock()
	// Kept data knows more of the phone's temporary addresses: one of them again would be no rotation.
	phoneTemp, guestKnown, err := seed.Known(ctx, filepath.Join(data, store.FileName), w)
	if err != nil {
		return err
	}
	phone := w.Phone()
	if err := network.AddAddr(ctx, phone.Temp(phoneTemp)); err != nil {
		return err
	}
	if err := network.AddNeighbour(ctx, phone.Temp(phoneTemp), phone.MAC); err != nil {
		return err
	}

	upstream, err := fakenet.ListenUpstream(w, insideUpstream)
	if err != nil {
		return err
	}
	defer func() { _ = upstream.Close() }()
	encrypted, trust, err := fakenet.ListenEncrypted(w, insideRoute)
	if err != nil {
		return err
	}
	defer func() { _ = encrypted.Close() }()
	trustFile, err := tempFile(trust)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(trustFile) }()

	// Ends when the caller's does, and with a cause when one of the servers does.
	ctx, fail := context.WithCancelCause(ctx)
	defer fail(nil)
	go keepOnline(ctx, network, fail)
	lists := fakenet.Handler(w, func(message string) { out.printf("notification received: %s", message) })
	srv := &http.Server{Handler: lists, ReadHeaderTimeout: readHeaderTimeout}
	go func() {
		if err := srv.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			fail(fmt.Errorf("list server: %w", err))
		}
	}()
	defer func() { _ = srv.Close() }()

	stop, err := startHomeguard(ctx, binary, childEnv(data, key, upstream.Addr(), trustFile), stderr, fail)
	if err != nil {
		return err
	}
	defer stop()
	go func() {
		if err := lan.Forward(ctx, ui, insideHTTP); err != nil {
			fail(fmt.Errorf("UI port: %w", err))
		}
	}()

	c, err := newClient("http://" + insideHTTP)
	if err != nil {
		return err
	}
	if err := c.setUpWhenReady(ctx, cfg.password, listsURL, kidHost(w), out.printf); err != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return fmt.Errorf("set homeguard up: %w", err)
	}
	if err := c.addRoute(ctx, "tls://"+encrypted.Addr(), routed(w)); err != nil {
		return fmt.Errorf("add the DNS route: %w", err)
	}
	out.printf("%s", summary(cfg, w))

	trafficCtx := ctx
	if cfg.duration > 0 {
		var cancel context.CancelFunc
		trafficCtx, cancel = context.WithTimeout(ctx, cfg.duration)
		defer cancel()
	}
	if err := traffic.Run(trafficCtx, traffic.Options{
		World:      w,
		Asker:      traffic.NewAsker(net.JoinHostPort(world.Router4.String(), "53"), net.JoinHostPort(world.Router6.String(), "53")),
		Scenarios:  cfg.scenarios,
		Rate:       cfg.rate,
		Seed:       cfg.seed,
		Join:       func(addr netip.Addr) error { return network.AddAddr(trafficCtx, addr) },
		Heard:      func(addr netip.Addr, mac string) error { return network.AddNeighbour(trafficCtx, addr, mac) },
		TempStart:  phoneTemp,
		OtherTemp:  seed.TodayTemp,
		GuestKnown: guestKnown,
		Rotate:     cfg.rotate,
		Freeze:     func(d *world.Device) error { return c.freeze(trafficCtx, d.Name+"."+world.LocalDomain) },
		Ban:        func(d *world.Device) error { return c.ban(trafficCtx, d.Name+"."+world.LocalDomain) },
		Border:     func(d *world.Device, tell bool) error { return joinBorder(trafficCtx, network, d, tell) },
		ListThreat: func(domain string) error {
			lists.AddThreat(domain)
			return c.refreshList(trafficCtx, listsAt(listsURL).ThreatURL)
		},
		Logf: func(format string, args ...any) {
			out.printf("%s %s", time.Now().Format(time.TimeOnly), fmt.Sprintf(format, args...))
		},
	}); err != nil {
		return err
	}
	return context.Cause(ctx) // nil after -duration
}

// joinBorder gives a device an address in the border router's network and, with tell, has it tell so from its link-local
// one. Only that one gets into the router's neighbour table.
func joinBorder(ctx context.Context, network *lan.LAN, d *world.Device, tell bool) error {
	if err := network.AddOutside(ctx, d.Border(), world.PrefixBorder.Bits()); err != nil || !tell {
		return err
	}
	if err := network.AddOutside(ctx, d.Link(), world.PrefixLink.Bits()); err != nil {
		return err
	}
	if err := network.AddNeighbour(ctx, d.Link(), d.MAC); err != nil {
		return err
	}
	return fakenet.Announce(ctx, lan.Interface, d)
}

// routedDomains is how many of the laptop's domains the DNS route is for: enough to be asked for within minutes.
const routedDomains = 8

func routed(w *world.World) []string {
	domains := w.Laptop().Domains()
	return domains[:min(routedDomains, len(domains))]
}

// tempFile writes content to a file outside the data directory, where it would be taken for a stranger's.
func tempFile(content []byte) (name string, err error) {
	f, err := os.CreateTemp("", "homeguard-sim-*.pem")
	if err != nil {
		return "", fmt.Errorf("certificate: %w", err)
	}
	_, err = f.Write(content)
	if err := errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("certificate: %w", err)
	}
	return f.Name(), nil
}

// kidHost is the name homeguard knows the kid's device by.
func kidHost(w *world.World) string { return w.Kid().Name + "." + world.LocalDomain }

// summary tells where homeguard is and what is about to happen.
func summary(cfg config, w *world.World) string {
	scenarios := "none"
	if len(cfg.scenarios) > 0 {
		scenarios = strings.Join(cfg.scenarios, ", ")
	}
	return fmt.Sprintf(`
UI:         %s
Password:   %s
Devices:    %d
Profile:    %s with Safe Search and "DNS stays here", for %s
Scenarios:  %s
Ask it:     nsenter -U -n --preserve-credentials -t %d dig @%s %s
Ctrl-C stops everything.
`, strings.TrimSuffix(httpx.LocalURL(cfg.http, ""), "/"), cfg.password, len(w.All()), kidsName, kidHost(w), scenarios,
		os.Getpid(), world.Router4, w.Phone().Names[0])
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
	if err := seed.Write(ctx, filepath.Join(dir, store.FileName), w, now, listsAt(listsURL)); err != nil {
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
// model's key would send the simulated names to a real model. trustFile holds the one certificate it trusts, by Go's own
// variable, so homeguard needs no exception for a resolver with a made-up one.
func childEnv(dataDir, key, upstream, trustFile string) []string {
	env := []string{
		"BACKEND_ADDR=" + insideHTTP,
		"BACKEND_DNS_ADDR=:53",
		"BACKEND_DATA_DIR=" + dataDir,
		"BACKEND_SECRET_KEY=" + key,
		"BACKEND_UPSTREAMS=" + upstream,
		"BACKEND_LOCAL_UPSTREAM=" + upstream,
		"BACKEND_LOCAL_DOMAINS=" + world.LocalDomain,
		"BACKEND_LOG_LEVEL=info",
		"SSL_CERT_FILE=" + trustFile,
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

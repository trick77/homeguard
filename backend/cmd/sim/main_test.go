package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/trick77/ship/kit/httpx"
	kitrun "github.com/trick77/ship/kit/run"
	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/sim/seed"
	"github.com/trick77/homeguard/internal/sim/traffic"
	"github.com/trick77/homeguard/internal/sim/world"
	"github.com/trick77/homeguard/internal/store"
)

const (
	// childMode makes the test binary play homeguard, which ends at once or waits for SIGTERM, or a simulator, which
	// waits for a signal or runs such a homeguard.
	childMode = "SIM_TEST_CHILD"
	// childStopped is the file the waiting homeguard makes when it got SIGTERM.
	childStopped = "SIM_TEST_STOPPED"
)

func TestMain(m *testing.M) {
	switch os.Getenv(childMode) {
	case "":
		os.Exit(m.Run())
	case "exit":
		fmt.Print("first\nlast without an end")
		os.Exit(3)
	case "wait":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
		fmt.Println("ready")
		<-ctx.Done()
		stop()
		if path := os.Getenv(childStopped); path != "" {
			_ = os.WriteFile(path, nil, 0o600)
			// The test may be over now: no coverage data into a directory it is deleting.
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
		fmt.Println("stopped")
	case "hangup":
		stopOnHangup()
		ctx, stop := kitrun.Context(context.Background())
		fmt.Println("ready")
		<-ctx.Done()
		stop()
		fmt.Println("stopped")
	case "simulator":
		env := append(os.Environ(), childMode+"=wait") // the last one counts
		if _, err := startHomeguard(context.Background(), os.Args[0], env, os.Stdout, func(error) {}); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		_, _ = io.Copy(io.Discard, os.Stdin) // until it is killed, or the test is
	}
}

// startChild runs the test binary in a mode, waits for its first line, want, and returns it with what it prints later.
func startChild(t *testing.T, mode, want string, env ...string) (*exec.Cmd, *bufio.Reader) {
	t.Helper()
	cmd := exec.CommandContext(waittest.Context(t), os.Args[0])
	cmd.Env = append(env, childMode+"="+mode, "GOCOVERDIR="+t.TempDir())
	if _, err := cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	out := bufio.NewReader(pipe)
	if line, err := out.ReadString('\n'); line != want {
		t.Fatalf("first line %q, %v, want %q", line, err, want)
	}
	return cmd, out
}

func TestStopOnHangup(t *testing.T) {
	if signal.Ignored(syscall.SIGHUP) {
		t.Skip("run with nohup")
	}
	cmd, out := startChild(t, "hangup", "ready\n")
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if line, err := out.ReadString('\n'); line != "stopped\n" {
		t.Errorf("last line %q, %v", line, err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the child ended with %v", err)
	}
}

func TestStartHomeguard_endsWithAKilledSimulator(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux tells a process that its parent died")
	}
	stopped := filepath.Join(t.TempDir(), "stopped")
	cmd, _ := startChild(t, "simulator", "homeguard | ready\n", childStopped+"="+stopped)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	waittest.For(t, "homeguard to stop", func() bool {
		_, err := os.Stat(stopped)
		return err == nil
	})
	_ = cmd.Wait() // killed
}

func parse(t *testing.T, args ...string) config {
	t.Helper()
	cfg, err := parseFlags(args, t.Output())
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestParseFlags(t *testing.T) {
	cfg := parse(t)
	if cfg.http != "127.0.0.1:3080" || cfg.rotate != 10*time.Minute ||
		!slices.Equal(cfg.scenarios, traffic.DefaultScenarios()) {
		t.Errorf("defaults: %+v", cfg)
	}
	if cfg := parse(t, "-scenarios", "threat,flood", "-rotate", "2m"); cfg.rotate != 2*time.Minute ||
		!slices.Equal(cfg.scenarios, []string{traffic.Threat, traffic.Flood}) {
		t.Errorf("chosen: %+v", cfg)
	}
	for _, args := range [][]string{
		{"-scenarios", "threat,nonsense"},
		{"-dns", ":5354"},
		{"-lists", "127.0.0.1:8081"},
		{"-http", "127.0.0.1"},
		{"-http", "127.0.0.1:0"},
		{"-rate", "0"},
		{"-rotate", "0"},
		{"-rotate", "-1m"},
		{"-duration", "-1s"},
		{"extra"},
	} {
		if _, err := parseFlags(args, t.Output()); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
}

func TestParseFlags_help(t *testing.T) {
	var help bytes.Buffer
	if _, err := parseFlags([]string{"-h"}, &help); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("error %v, want flag.ErrHelp", err)
	}
	all, err := traffic.ParseScenarios("all")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range append(all, "-keep", "-rotate", "-duration") {
		if !strings.Contains(help.String(), "  "+want) {
			t.Errorf("the usage lacks %s", want)
		}
	}
}

func TestChildEnv(t *testing.T) {
	t.Setenv("LLMWIRE_ZAI_API_KEY", "x")
	t.Setenv("BACKEND_CLIENTS", "2001:db8::/56")
	t.Setenv("BACKEND_LLM_MODEL", "x")
	t.Setenv("TZ", "Europe/Zurich")
	const upstream = "127.0.0.1:41234"
	want := []string{
		"BACKEND_ADDR=127.0.0.1:3080",
		"BACKEND_DNS_ADDR=:53",
		"BACKEND_DATA_DIR=/data",
		"BACKEND_SECRET_KEY=key",
		"BACKEND_UPSTREAMS=" + upstream,
		"BACKEND_LOCAL_UPSTREAM=" + upstream,
		"BACKEND_LOCAL_DOMAINS=lan",
		"BACKEND_LOG_LEVEL=info",
		"SSL_CERT_FILE=/trust.pem",
	}
	if got := childEnv("/data", "key", upstream, "/trust.pem"); !slices.Equal(got, append(slices.Clone(want), "TZ=Europe/Zurich")) {
		t.Errorf("with TZ: %q", got)
	}
	if err := os.Unsetenv("TZ"); err != nil { // t.Setenv puts it back
		t.Fatal(err)
	}
	if got := childEnv("/data", "key", upstream, "/trust.pem"); !slices.Equal(got, want) {
		t.Errorf("without TZ: %q", got)
	}
}

func newWorld(t *testing.T) *world.World {
	t.Helper()
	w, err := world.New(1, 4)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func prepare(t *testing.T, dir string, keep bool) string {
	t.Helper()
	key, unlock, err := prepareData(t.Context(), dir, keep, newWorld(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	return key
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// checkSeeded fails unless dir holds the marker with key and a database with the devices and the lists.
func checkSeeded(t *testing.T, dir, key string) {
	t.Helper()
	if len(key) != 64 || read(t, filepath.Join(dir, markerName)) != key {
		t.Errorf("the marker does not hold the key %q", key)
	}
	for path, want := range map[string]os.FileMode{dir: 0o750, filepath.Join(dir, markerName): 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got&^want != 0 {
			t.Errorf("%s has mode %o, want %o", path, got, want)
		}
	}
	st, err := store.Open(t.Context(), filepath.Join(dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	var devices int
	if err := st.DB.QueryRowContext(t.Context(), `SELECT count(*) FROM device`).Scan(&devices); err != nil {
		t.Fatal(err)
	}
	if want := len(newWorld(t).All()); devices != want {
		t.Errorf("%d devices in the database, want %d", devices, want)
	}
	var lists int
	if err := st.DB.QueryRowContext(t.Context(), `SELECT count(*) FROM list WHERE enabled = 1 AND
		(class = 'nuisance' AND url = 'http://127.0.0.1:8081/ads.txt' OR
		class = 'threat' AND url = 'http://127.0.0.1:8081/threat.txt' OR
		class = 'resolvers' AND url = 'http://127.0.0.1:8081/resolvers.txt' OR
		class = 'engines' AND url = 'http://127.0.0.1:8081/engines.txt')`).Scan(&lists); err != nil {
		t.Fatal(err)
	}
	if lists != 4 {
		t.Errorf("%d of the lists of the list server in the database, want 4", lists)
	}
}

func TestPrepareData_fresh(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing, keep %v", keep), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data", "sim")
			checkSeeded(t, dir, prepare(t, dir, keep))
		})
		t.Run(fmt.Sprintf("empty, keep %v", keep), func(t *testing.T) {
			dir := t.TempDir()
			checkSeeded(t, dir, prepare(t, dir, keep))
		})
	}
	t.Run("marker without database, keep", func(t *testing.T) {
		dir := t.TempDir()
		write(t, filepath.Join(dir, markerName), "old")
		checkSeeded(t, dir, prepare(t, dir, true))
	})
}

func TestPrepareData_wipesItsOwn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sim")
	old := prepare(t, dir, false)
	stray := filepath.Join(dir, "stray")
	write(t, stray, "x")
	key := prepare(t, dir, false)
	if key == old {
		t.Error("the key is the old one")
	}
	if _, err := os.Stat(stray); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stray file is still there: %v", err)
	}
	checkSeeded(t, dir, key)
}

func TestPrepareData_refusesOthers(t *testing.T) {
	for _, keep := range []bool{false, true} {
		dir := t.TempDir()
		files := []string{filepath.Join(dir, "letter.txt"), filepath.Join(dir, store.FileName)}
		for _, f := range files {
			write(t, f, "mine")
		}
		_, _, err := prepareData(t.Context(), dir, keep, newWorld(t), time.Now())
		if want := "refusing to delete " + dir + ": not a simulator directory"; err == nil || err.Error() != want {
			t.Errorf("keep %v: error %v, want %s", keep, err, want)
		}
		for _, f := range files {
			if read(t, f) != "mine" {
				t.Errorf("keep %v: %s changed", keep, f)
			}
		}
	}
}

func TestPrepareData_keeps(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sim")
	database := filepath.Join(dir, store.FileName)
	key := prepare(t, dir, false)
	before := read(t, database)
	if got := prepare(t, dir, true); got != key {
		t.Errorf("key %q, want %q", got, key)
	}
	if read(t, database) != before {
		t.Error("the database changed")
	}
}

// What a seeding cut short leaves is neither kept nor refused.
func TestPrepareData_seedingCutShort(t *testing.T) {
	for _, keep := range []bool{false, true} {
		dir := t.TempDir()
		seeding, stray := filepath.Join(dir, seedingName), filepath.Join(dir, "stray")
		write(t, seeding, "")
		write(t, stray, "x")
		write(t, filepath.Join(dir, store.FileName), "half a database")
		checkSeeded(t, dir, prepare(t, dir, keep))
		for _, f := range []string{seeding, stray} {
			if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("keep %v: %s is still there: %v", keep, f, err)
			}
		}
	}
}

func TestPrepareData_locked(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sim")
	database, marker := filepath.Join(dir, store.FileName), filepath.Join(dir, markerName)
	key, unlock, err := prepareData(t.Context(), dir, false, newWorld(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	before := read(t, database)
	for _, keep := range []bool{false, true} {
		_, _, err := prepareData(t.Context(), dir, keep, newWorld(t), time.Now())
		if want := dir + " is in use by a running simulator"; err == nil || err.Error() != want {
			t.Errorf("keep %v: error %v, want %s", keep, err, want)
		}
		if read(t, database) != before || read(t, marker) != key {
			t.Errorf("keep %v: the data changed", keep)
		}
	}
	unlock()
	if got := prepare(t, dir, true); got != key {
		t.Errorf("key %q after the lock, want %q", got, key)
	}
}

// snapshot returns everything below dir: the files' contents, and the mode and time of all.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	all := map[string]string{}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		all[path] = fmt.Sprint(info.Mode(), info.ModTime())
		if !d.IsDir() {
			all[path] += read(t, path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return all
}

// A host that cannot run the LAN, or has the UI's port taken, keeps whatever is in the data directory.
func TestRunOutside_leavesDataAlone(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	noNamespace := errors.New("no namespaces here")

	for name, fill := range map[string]func(t *testing.T, dir string){
		"foreign": func(t *testing.T, dir string) {
			t.Helper()
			if err := os.Mkdir(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "letter.txt"), "mine")
		},
		"simulator": func(t *testing.T, dir string) { t.Helper(); prepare(t, dir, false) },
		"missing":   func(*testing.T, string) {},
	} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "sim")
			fill(t, dir)
			before := snapshot(t, parent)

			args := []string{"-homeguard", os.Args[0], "-data", dir, "-http", taken.Addr().String()}
			cfg := parse(t, args...)
			_, err := runOutside(t.Context(), cfg, args, func() error { return noNamespace })
			if !errors.Is(err, noNamespace) || !strings.Contains(err.Error(), noNamespace.Error()) {
				t.Errorf("error %v, want one with the cause", err)
			}
			_, err = runOutside(t.Context(), cfg, args, func() error { return nil })
			if !errors.Is(err, syscall.EADDRINUSE) || !strings.HasPrefix(err.Error(), "-http: ") {
				t.Errorf("error %v, want -http in use", err)
			}
			if after := snapshot(t, parent); !maps.Equal(after, before) {
				t.Error("the data changed")
			}
		})
	}
}

func TestLANHosts(t *testing.T) {
	w := newWorld(t)
	macs := map[netip.Addr]string{}
	for _, h := range lanHosts(w) {
		macs[h.Addr] = h.MAC
	}
	want := map[netip.Addr]string{world.Silent.V4: world.Silent.MAC}
	for _, d := range slices.Concat(w.Twins, world.Unnamed) {
		want[d.V4] = d.MAC
	}
	for _, d := range w.Devices {
		want[d.V4] = d.MAC
		if d.V6.IsValid() {
			want[d.V6] = d.MAC
		}
		if d.Apple {
			want[d.Temp(seed.TodayTemp)] = d.MAC
		}
	}
	if !maps.Equal(macs, want) {
		t.Errorf("hosts %v, want %v", macs, want)
	}
}

// A database without its history must not be there for a later -keep.
func TestPrepareData_interrupted(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sim")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := prepareData(ctx, dir, false, newWorld(t), time.Now()); !errors.Is(err, context.Canceled) {
		t.Errorf("error %v, want context.Canceled", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory is still there: %v", err)
	}
}

func TestRunOutside_noBinary(t *testing.T) {
	dir := t.TempDir()
	args := []string{"-homeguard", filepath.Join(dir, "missing"), "-data", filepath.Join(dir, "sim")}
	cfg := parse(t, args...)
	_, err := runOutside(t.Context(), cfg, args, func() error { return nil })
	if err == nil || !strings.Contains(err.Error(), "make build") {
		t.Errorf("error %v, want one that names make build", err)
	}
	if _, err := os.Stat(cfg.data); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the data directory was touched: %v", err)
	}
}

func TestStartHomeguard_exits(t *testing.T) {
	var log bytes.Buffer
	exited := make(chan error, 1)
	stop, err := startHomeguard(t.Context(), os.Args[0], []string{childMode + "=exit", "GOCOVERDIR=" + t.TempDir()}, &log,
		func(err error) { exited <- err })
	if err != nil {
		t.Fatal(err)
	}
	if err := waittest.Recv(t, "the end of the child", exited); err == nil || !strings.Contains(err.Error(), "status 3") {
		t.Errorf("error %v, want exit status 3", err)
	}
	stop()
	if got, want := log.String(), "homeguard | first\nhomeguard | last without an end\n"; got != want {
		t.Errorf("log %q, want %q", got, want)
	}
}

// signalWriter hands every write to a channel.
type signalWriter chan string

func (w signalWriter) Write(p []byte) (int, error) {
	w <- string(p)
	return len(p), nil
}

func TestStartHomeguard_stops(t *testing.T) {
	log := make(signalWriter, 10)
	exited := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	stop, err := startHomeguard(ctx, os.Args[0], []string{childMode + "=wait", "GOCOVERDIR=" + t.TempDir()}, log, func(err error) { exited <- err })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if got := waittest.Recv(t, "the start of the child", log); got != "homeguard | ready\n" {
		t.Errorf("log %q", got)
	}
	cancel() // does not end it, or its last line would not be there yet
	stop()
	if got := waittest.Recv(t, "the last line of the child", log); got != "homeguard | stopped\n" {
		t.Errorf("log %q", got)
	}
	waittest.Recv(t, "the end of the child", exited)
}

// fakeAPI is the part of homeguard's API the setup uses.
type fakeAPI struct {
	mu            sync.Mutex
	unready       int // so many health checks fail
	loadAfter     int // a list is loaded once it was asked for so often
	refuseChannel bool
	password      string
	lists         []map[string]any
	channels      []map[string]string
	behaviour     map[string]any
	dns           map[string]any   // the last body of its PUT
	policies      []map[string]any // beside the default one
	noKid         bool             // the kid's device is not known
	routes        []map[string]any
	puts          []string // path and body, only of the policies and devices
	posts         map[string]int
	polls         int
}

func startAPI(t *testing.T, a *fakeAPI) *httptest.Server {
	t.Helper()
	a.posts = map[string]int{}
	a.behaviour = map[string]any{"sensitivity": "high", "digestHour": 7.0, "rdap": true, "weeklySummary": true}
	s := httptest.NewServer(a)
	t.Cleanup(s.Close)
	return s
}

func (a *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.Method == http.MethodPost {
		a.posts[r.URL.Path]++
	}
	open := r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/api/v1/auth/")
	if _, err := r.Cookie("session"); err != nil && !open {
		httpx.WriteError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /healthz":
		if a.unready > 0 {
			a.unready--
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	case "GET /api/v1/auth/state":
		httpx.WriteJSON(w, http.StatusOK, map[string]bool{"setup": a.password != "", "loggedIn": false})
	case "POST /api/v1/auth/setup", "POST /api/v1/auth/login":
		a.logIn(w, r)
	case "GET /api/v1/lists":
		a.polls++
		for _, l := range a.lists {
			if a.polls >= a.loadAfter {
				l["rules"], l["updatedAt"] = 10, "2026-06-17T12:00:00Z"
			}
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"lists": a.lists})
	case "POST /api/v1/lists":
		b := body[map[string]any](r)
		b["enabled"], b["rules"], b["updatedAt"], b["error"] = true, 0, nil, ""
		a.lists = append(a.lists, b)
		b["id"] = len(a.lists)
		w.WriteHeader(http.StatusCreated)
	case "POST /api/v1/lists/1/refresh", "POST /api/v1/lists/2/refresh", "POST /api/v1/lists/3/refresh",
		"POST /api/v1/lists/4/refresh": // the lists are added in any order
		w.WriteHeader(http.StatusNoContent)
	case "GET /api/v1/channels":
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"channels": a.channels})
	case "POST /api/v1/channels":
		if a.refuseChannel {
			httpx.WriteError(w, http.StatusBadRequest, "no such service")
			return
		}
		a.channels = append(a.channels, body[map[string]string](r))
		w.WriteHeader(http.StatusCreated)
	case "PUT /api/v1/behaviour":
		a.behaviour = body[map[string]any](r)
		fallthrough
	case "GET /api/v1/behaviour":
		httpx.WriteJSON(w, http.StatusOK, a.behaviour)
	case "PUT /api/v1/dns":
		a.dns = body[map[string]any](r)
		httpx.WriteJSON(w, http.StatusOK, a.dns)
	case "GET /api/v1/dns":
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"rateLimit": 20, "rebindProtection": false, "queryRows": 3, "cacheEntries": 4,
		})
	case "GET /api/v1/dns-routes":
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"routes": a.routes})
	case "POST /api/v1/dns-routes":
		a.routes = append(a.routes, body[map[string]any](r))
		w.WriteHeader(http.StatusCreated)
	case "GET /api/v1/policies":
		all := append([]map[string]any{{"id": 1, "name": "Default"}}, a.policies...)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"policies": all})
	case "POST /api/v1/policies":
		p := map[string]any{"id": 5, "name": body[map[string]string](r)["name"]}
		a.policies = append(a.policies, p)
		httpx.WriteJSON(w, http.StatusCreated, p)
	case "GET /api/v1/devices":
		devices := []map[string]any{{"id": 7, "name": "other.lan"}}
		if !a.noKid {
			devices = append(devices, map[string]any{"id": 8, "name": kidDevice})
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"devices": devices})
	case "PUT /api/v1/policies/5", "PUT /api/v1/devices/8/policy", "PUT /api/v1/devices/8/freeze",
		"PUT /api/v1/devices/8/ban":
		b, _ := io.ReadAll(r.Body)
		a.puts = append(a.puts, r.URL.Path+" "+string(b))
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// logIn takes any first password, later only that one.
func (a *fakeAPI) logIn(w http.ResponseWriter, r *http.Request) {
	password := body[map[string]string](r)["password"]
	switch login := strings.HasSuffix(r.URL.Path, "/login"); {
	case login != (a.password != ""):
		httpx.WriteError(w, http.StatusConflict, "wrong way in")
		return
	case login && password != a.password:
		httpx.WriteError(w, http.StatusUnauthorized, "wrong password")
		return
	}
	a.password = password
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", Path: "/", HttpOnly: true})
	w.WriteHeader(http.StatusNoContent)
}

// body reads a request's JSON; what is none gives the zero value, which no test expects.
func body[T any](r *http.Request) (v T) {
	_ = json.NewDecoder(r.Body).Decode(&v)
	return v
}

const (
	listServer = "http://127.0.0.1:8081/"
	kidDevice  = "ipad-kinder.lan"
)

// setUp runs the setup against s and returns what it printed.
func setUp(t *testing.T, s *httptest.Server, password string) (string, error) {
	t.Helper()
	c, err := newClient(s.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer c.http.CloseIdleConnections()
	c.healthPoll, c.listPoll = time.Millisecond, time.Millisecond
	var out bytes.Buffer
	err = c.setUpWhenReady(waittest.Context(t), password, listServer, kidDevice, (&printer{w: &out}).printf)
	return out.String(), err
}

func TestSetUp_idempotent(t *testing.T) {
	a := &fakeAPI{unready: 3, loadAfter: 5}
	s := startAPI(t, a)
	for pass, posts := range []map[string]int{
		{
			"/api/v1/auth/setup": 1, "/api/v1/lists": 4, "/api/v1/channels": 1, "/api/v1/policies": 1,
		},
		{
			"/api/v1/auth/setup": 1, "/api/v1/lists": 4, "/api/v1/channels": 1, "/api/v1/policies": 1,
			"/api/v1/auth/login": 1,
		},
	} {
		if out, err := setUp(t, s, "simulator-password"); err != nil || out != "" {
			t.Fatalf("pass %d: %v, printed %q", pass, err, out)
		}
		if !maps.Equal(a.posts, posts) {
			t.Errorf("pass %d: posts %v, want %v", pass, a.posts, posts)
		}
	}
	classes := map[any]any{}
	for _, l := range a.lists {
		classes[l["url"]] = l["class"]
	}
	if want := (map[any]any{
		"http://127.0.0.1:8081/ads.txt": "nuisance", "http://127.0.0.1:8081/threat.txt": "threat",
		"http://127.0.0.1:8081/resolvers.txt": "resolvers", "http://127.0.0.1:8081/engines.txt": "engines",
	}); !maps.Equal(classes, want) {
		t.Errorf("lists %v, want %v", classes, want)
	}
	if want := map[string]string{
		"name": "simulator", "url": "generic+http://127.0.0.1:8081/notify",
	}; !maps.Equal(a.channels[0], want) {
		t.Errorf("channel %v, want %v", a.channels[0], want)
	}
	if want := (map[string]any{
		"sensitivity": "high", "digestHour": 7.0, "rdap": false, "weeklySummary": true,
	}); !maps.Equal(a.behaviour, want) {
		t.Errorf("behaviour %v, want %v", a.behaviour, want)
	}
	if want := (map[string]any{"rateLimit": 20.0, "rebindProtection": true}); !maps.Equal(a.dns, want) {
		t.Errorf("DNS settings %v, want %v", a.dns, want)
	}
}

func TestSetUp_kids(t *testing.T) {
	const (
		safe   = `/api/v1/policies/5 {"keepDns":true,"safeSearch":true,"services":["twitch"],"youtube":"moderate"}`
		device = `/api/v1/devices/8/policy {"policy":5}`
	)
	a := &fakeAPI{}
	if out, err := setUp(t, startAPI(t, a), "simulator-password"); err != nil || out != "" {
		t.Fatalf("%v, printed %q", err, out)
	}
	if len(a.policies) != 1 || a.policies[0]["name"] != "Kids" {
		t.Errorf("policies %v, want Kids", a.policies)
	}
	if want := []string{safe, device}; !slices.Equal(a.puts, want) {
		t.Errorf("puts %q, want %q", a.puts, want)
	}

	a = &fakeAPI{noKid: true}
	out, err := setUp(t, startAPI(t, a), "simulator-password")
	if err != nil || out != "no device ipad-kinder.lan for the profile Kids\n" {
		t.Errorf("without the device: %v, printed %q", err, out)
	}
	if want := []string{safe}; !slices.Equal(a.puts, want) {
		t.Errorf("without the device: puts %q, want %q", a.puts, want)
	}
}

func TestSummary_kids(t *testing.T) {
	w := newWorld(t)
	want := "\nProfile:    Kids with Safe Search and \"DNS stays here\", for " + w.Kid().Name + ".lan\n"
	if got := summary(parse(t), w); !strings.Contains(got, want) {
		t.Errorf("summary %q lacks %q", got, want)
	}
}

// loggedIn returns a client of s after the setup.
func loggedIn(t *testing.T, s *httptest.Server) *client {
	t.Helper()
	c, err := newClient(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.http.CloseIdleConnections)
	c.healthPoll, c.listPoll = time.Millisecond, time.Millisecond
	if err := c.setUpWhenReady(waittest.Context(t), "simulator-password", listServer, kidDevice, t.Logf); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClient_addRoute(t *testing.T) {
	a := &fakeAPI{}
	c := loggedIn(t, startAPI(t, a))
	for range 2 { // the second one finds it, as with kept data
		if err := c.addRoute(waittest.Context(t), "tls://127.0.0.2:853", []string{"a.example"}); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := fmt.Sprint(a.routes),
		"[map[domains:[a.example] name:Sensitive upstreams:[map[address:tls://127.0.0.2:853]]]]"; got != want {
		t.Errorf("routes %s, want %s", got, want)
	}
}

func TestClient_freeze(t *testing.T) {
	a := &fakeAPI{}
	c := loggedIn(t, startAPI(t, a))
	if err := c.freeze(waittest.Context(t), kidDevice); err != nil {
		t.Error(err)
	}
	if got := a.puts[len(a.puts)-1]; got != "/api/v1/devices/8/freeze " {
		t.Errorf("last put %q, want the freeze", got)
	}
	if err := c.ban(waittest.Context(t), kidDevice); err != nil {
		t.Error(err)
	}
	if got := a.puts[len(a.puts)-1]; got != "/api/v1/devices/8/ban " {
		t.Errorf("last put %q, want the ban", got)
	}
	if err := c.freeze(waittest.Context(t), "nobody.lan"); err == nil {
		t.Error("froze a device that is not there")
	}
}

func TestClient_refreshList(t *testing.T) {
	a := &fakeAPI{}
	c := loggedIn(t, startAPI(t, a))
	url := listsAt(strings.TrimSuffix(listServer, "/")).ThreatURL
	if err := c.refreshList(waittest.Context(t), url); err != nil {
		t.Error(err)
	}
	i := slices.IndexFunc(a.lists, func(l map[string]any) bool { return l["url"] == url })
	if path := fmt.Sprintf("/api/v1/lists/%v/refresh", a.lists[i]["id"]); a.posts[path] != 1 {
		t.Errorf("posts %v, want one of %s", a.posts, path)
	}
	if err := c.refreshList(waittest.Context(t), "http://other.example/"); err == nil {
		t.Error("refreshed a list that is not there")
	}
}

func TestSetUp_waitsForLists(t *testing.T) {
	a := &fakeAPI{loadAfter: 6}
	if _, err := setUp(t, startAPI(t, a), "simulator-password"); err != nil {
		t.Fatal(err)
	}
	if a.polls != a.loadAfter {
		t.Errorf("done after %d looks at the lists, want %d", a.polls, a.loadAfter)
	}
}

func TestSetUp_channelRefused(t *testing.T) {
	a := &fakeAPI{refuseChannel: true}
	out, err := setUp(t, startAPI(t, a), "simulator-password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "no notification channel: ") || !strings.Contains(out, "no such service") {
		t.Errorf("printed %q", out)
	}
	if len(a.lists) != 4 || a.behaviour["rdap"] != false {
		t.Errorf("the setup did not go on: %v, %v", a.lists, a.behaviour)
	}
}

func TestSetUp_wrongPassword(t *testing.T) {
	_, err := setUp(t, startAPI(t, &fakeAPI{password: "another-password"}), "simulator-password")
	if err == nil || !strings.Contains(err.Error(), "-password") || !strings.Contains(err.Error(), "-keep") {
		t.Errorf("error %v, want one that names -password and -keep", err)
	}
}

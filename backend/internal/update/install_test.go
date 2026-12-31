package update

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/store"
)

// releases is GitHub with 0.2.0 as the latest release. The package of a version is "package <version>".
type releases struct {
	damaged string        // the version whose download is not what its checksum says
	hold    chan struct{} // nil, or closed to let the downloads go
}

func (g *releases) RoundTrip(r *http.Request) (*http.Response, error) {
	answer := func(status int, body string) (*http.Response, error) {
		return &http.Response{
			StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r,
		}, nil
	}
	url := r.URL.String()
	if url == latestURL {
		return answer(http.StatusOK, `{"tag_name":"0.2.0"}`)
	}
	if version, ok := strings.CutPrefix(url, releaseURL); ok {
		sum := sha256.Sum256([]byte("package " + version))
		return answer(http.StatusOK, fmt.Sprintf(`{"assets":[{"name":"other","digest":"sha256:00"},
			{"name":%q,"digest":"sha256:%s"}]}`, assetName, hex.EncodeToString(sum[:])))
	}
	if g.hold != nil {
		<-g.hold
	}
	version := strings.TrimSuffix(strings.TrimPrefix(url, assetURL), "/"+assetName)
	if version == g.damaged {
		return answer(http.StatusOK, "half a pack")
	}
	return answer(http.StatusOK, "package "+version)
}

type installerFixture struct {
	*Installer
	launched chan []string
	err      error // of the launch
}

// newInstaller returns an Installer of the running version 0.1.0 that knows of 0.2.0.
func newInstaller(t *testing.T, g *releases) *installerFixture {
	t.Helper()
	dir := t.TempDir()
	database := filepath.Join(dir, store.FileName)
	st, err := store.Open(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SetSetting(t.Context(), "probe", "kept"); err != nil {
		t.Fatal(err)
	}
	c := New(Options{
		DB: st.DB, HTTP: &http.Client{Transport: g}, Version: "0.1.0", Log: slog.New(slog.DiscardHandler),
	})
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "update.sh")
	if err := os.WriteFile(script, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &installerFixture{launched: make(chan []string, 1)}
	f.Installer = NewInstaller(InstallOptions{
		Checker: c, Database: database, Script: script,
		Launch: func(_ context.Context, args ...string) error {
			f.launched <- args
			return f.err
		},
	})
	return f
}

func (f *installerFixture) settled(t *testing.T) {
	t.Helper()
	waittest.For(t, "the end of the preparations", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return !f.busy
	})
}

func (f *installerFixture) wrote(t *testing.T, result string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, resultFile), []byte(result+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInstall_handsOver(t *testing.T) {
	g := &releases{hold: make(chan struct{})}
	f := newInstaller(t, g)
	if s := f.State(); s != (InstallState{Supported: true}) {
		t.Fatalf("before: %+v", s)
	}
	if err := f.Install(t.Context(), "0.2.0"); err != nil {
		t.Fatal(err)
	}
	if s := f.State(); !s.Installing {
		t.Errorf("while downloading: %+v", s)
	}
	if err := f.Install(t.Context(), "0.2.0"); !errors.Is(err, ErrInstalling) {
		t.Errorf("a second one while downloading: %v", err)
	}
	close(g.hold)
	args := waittest.Recv(t, "the launch", f.launched)
	f.settled(t)
	if want := []string{f.opt.Script, f.dir, f.opt.Database, "0.2.0"}; !slices.Equal(args, want) {
		t.Errorf("launched %q, want %q", args, want)
	}
	for name, want := range map[string]string{"new.pkg": "package 0.2.0", "old.pkg": "package 0.1.0"} {
		if b, err := os.ReadFile(filepath.Join(f.dir, name)); err != nil || string(b) != want {
			t.Errorf("%s = %q, %v", name, b, err)
		}
	}
	db, err := sql.Open("sqlite3", "file:"+filepath.Join(f.dir, "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var value string
	if err := db.QueryRowContext(t.Context(), `SELECT value FROM setting WHERE key = 'probe'`).Scan(&value); err != nil ||
		value != "kept" {
		t.Errorf("the copy of the database: %q, %v", value, err)
	}
	if s := f.State(); !s.Installing || s.Problem != "" {
		t.Errorf("while the script runs: %+v", s)
	}
	if err := f.Install(t.Context(), "0.2.0"); !errors.Is(err, ErrInstalling) {
		t.Errorf("a second one while the script runs: %v", err)
	}
}

func TestInstall_refuses(t *testing.T) {
	f := newInstaller(t, &releases{})
	for _, version := range []string{"", "0.1.0", "0.3.0", "../0.2.0"} {
		if err := f.Install(t.Context(), version); !errors.Is(err, ErrInstall) {
			t.Errorf("%q: %v", version, err)
		}
	}
	if err := os.Remove(f.opt.Script); err != nil {
		t.Fatal(err)
	}
	if err := f.Install(t.Context(), "0.2.0"); !errors.Is(err, ErrInstall) {
		t.Errorf("without the script: %v", err)
	}
	if f.State().Supported {
		t.Error("supported without the script")
	}
}

func TestInstall_nothingLaunchedWithoutBothPackages(t *testing.T) {
	for _, version := range []string{"0.2.0", "0.1.0"} {
		f := newInstaller(t, &releases{damaged: version})
		if err := f.Install(t.Context(), "0.2.0"); err != nil {
			t.Fatal(err)
		}
		f.settled(t)
		if s := f.State(); s.Installing || !strings.Contains(s.Problem, version+" is damaged") {
			t.Errorf("%s: %+v", version, s)
		}
		if len(f.launched) != 0 {
			t.Errorf("%s: launched", version)
		}
		if _, err := os.Stat(f.dir); err == nil {
			t.Errorf("%s: the downloads are still there", version)
		}
	}
}

func TestInstall_launchFails(t *testing.T) {
	f := newInstaller(t, &releases{})
	f.err = errors.New("no such file")
	if err := f.Install(t.Context(), "0.2.0"); err != nil {
		t.Fatal(err)
	}
	waittest.Recv(t, "the launch", f.launched)
	f.settled(t)
	if s := f.State(); s.Installing || !strings.Contains(s.Problem, "no such file") {
		t.Errorf("%+v", s)
	}
	f.err = nil
	if err := f.Install(t.Context(), "0.2.0"); err != nil {
		t.Errorf("another try: %v", err)
	}
	waittest.Recv(t, "the second launch", f.launched)
	f.settled(t)
}

func TestInstallState_result(t *testing.T) {
	f := newInstaller(t, &releases{})
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for result, want := range map[string]string{
		"failed 0.2.0":      "refused 0.2.0",
		"rolled_back 0.2.0": "0.2.0 did not start",
		"broken 0.2.0":      "going back failed",
		"rolled_back 0.1.0": "", // installed by hand since
		"rolled_back 0.0.9": "", // a later one was
		"installing 0.1.0":  "", // the new release, before the script has written its result
	} {
		f.wrote(t, result)
		if s := f.State(); s.Installing || !strings.Contains(s.Problem, want) || (want == "") != (s.Problem == "") {
			t.Errorf("%s: %+v", result, s)
		}
	}
	f.wrote(t, "installing 0.2.0")
	if s := f.State(); !s.Installing {
		t.Errorf("under way: %+v", s)
	}
	old := time.Now().Add(-2 * maxInstall)
	if err := os.Chtimes(filepath.Join(f.dir, resultFile), old, old); err != nil {
		t.Fatal(err)
	}
	if s := f.State(); s.Installing || !strings.Contains(s.Problem, "interrupted") {
		t.Errorf("nobody works on it any more: %+v", s)
	}
}

package update

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	releaseURL = "https://api.github.com/repos/trick77/homeguard/releases/tags/"
	assetURL   = "https://github.com/trick77/homeguard/releases/download/"
	assetName  = "homeguard-freebsd-amd64.pkg"

	// Script is where the package puts the script that does the installing. No such file: this homeguard did not come
	// as that package and cannot install one.
	Script = "/usr/local/opnsense/scripts/homeguard/update.sh"

	prepareTimeout = 10 * time.Minute
	// maxInstall is longer than the script can take, both its waits included. A result still open after that has nobody
	// working on it: the power went, for one.
	maxInstall = 15 * time.Minute
	maxPackage = 200 << 20

	resultFile = "result" // the script writes it too
	installing = "installing"
)

var (
	// ErrInstall is Install's answer when there is nothing to install, or not that version.
	ErrInstall = errors.New("this version cannot be installed")
	// ErrInstalling is Install's answer while an update is under way.
	ErrInstalling = errors.New("an update is under way")
)

// InstallOptions configures an Installer.
type InstallOptions struct {
	Checker  *Checker
	Database string // the database's file; the packages go into a directory beside it
	Script   string
	// Launch starts the script so that it outlives homeguard; nil for the real way.
	Launch func(ctx context.Context, args ...string) error
}

// Installer installs the release its Checker found. Only when told to: nothing here acts by itself.
type Installer struct {
	opt InstallOptions
	db  *sql.DB
	log *slog.Logger
	dir string

	mu      sync.Mutex
	busy    bool   // preparing; once the script runs, the result file says so
	problem string // why the last try got no further than preparing
}

// NewInstaller returns an Installer.
func NewInstaller(o InstallOptions) *Installer {
	if o.Launch == nil {
		o.Launch = launch
	}
	return &Installer{
		opt: o, db: o.Checker.opt.DB, log: o.Checker.opt.Log, dir: filepath.Join(filepath.Dir(o.Database), "update"),
	}
}

// launch detaches the script: homeguard's supervisor would take it down with homeguard.
func launch(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "/usr/sbin/daemon", append([]string{"-f", "/bin/sh"}, args...)...) //nolint:gosec // no shell, and only a parsed version comes from outside
	// Not homeguard's environment, it holds the secret key.
	cmd.Env = []string{
		"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin", "HOME=/root", "ASSUME_ALWAYS_YES=yes",
	}
	return cmd.Run()
}

// InstallState is what the UI shows of an installation.
type InstallState struct {
	Supported  bool // this homeguard came as the package
	Installing bool
	Problem    string // why the last one failed, "" when it did not
}

// State returns how far an installation is, one that a restart lies in included.
func (i *Installer) State() InstallState {
	i.mu.Lock()
	defer i.mu.Unlock()
	s := InstallState{Supported: i.supported()}
	if !s.Supported {
		return s
	}
	if s.Installing, s.Problem = i.busy, i.problem; s.Installing || s.Problem != "" {
		return s
	}
	outcome, version, at := i.result()
	// That release runs, whatever the script has yet to write, or a later one installed by hand since.
	if target, ok := parse(version); !ok || slices.Compare(target, i.opt.Checker.running) <= 0 {
		return s
	}
	switch outcome {
	case installing:
		if time.Since(at) < maxInstall {
			s.Installing = true
		} else {
			s.Problem = fmt.Sprintf("the update to %s was interrupted", version)
		}
	case "failed":
		s.Problem = fmt.Sprintf("the package manager refused %s, nothing was changed", version)
	case "rolled_back":
		s.Problem = fmt.Sprintf("%s did not start, the version before is back", version)
	case "broken":
		s.Problem = fmt.Sprintf("%s did not start, and going back failed too, the system log says why", version)
	}
	return s
}

func (i *Installer) supported() bool {
	_, err := os.Stat(i.opt.Script)
	return err == nil && i.opt.Checker.running != nil
}

// result reads the result file; all of it zero when there is none.
func (i *Installer) result() (outcome, version string, at time.Time) {
	path := filepath.Join(i.dir, resultFile)
	info, err := os.Stat(path)
	if err != nil {
		return "", "", time.Time{}
	}
	b, err := os.ReadFile(path) //nolint:gosec // our own directory
	if err != nil {
		return "", "", time.Time{}
	}
	outcome, version, _ = strings.Cut(strings.TrimSpace(string(b)), " ")
	return outcome, version, info.ModTime()
}

// Install starts the installation of version, which has to be the newer release State of the Checker names: what is
// installed is what the owner saw. It returns at once, State has the rest.
func (i *Installer) Install(ctx context.Context, version string) error {
	known, err := i.opt.Checker.State(ctx)
	if err != nil {
		return err
	}
	if !known.Available || known.Latest != version || !i.supported() {
		return ErrInstall
	}
	if i.State().Installing {
		return ErrInstalling
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.busy {
		return ErrInstalling
	}
	i.busy, i.problem = true, ""
	// Not the request's context: a closed browser does not end it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), prepareTimeout)
	go func() {
		defer cancel()
		err := i.install(ctx, version)
		i.mu.Lock()
		defer i.mu.Unlock()
		i.busy = false
		if err != nil {
			i.problem = err.Error()
			i.log.Error("the update failed, nothing was changed", "version", version, "err", err)
		}
	}()
	return nil
}

// install does all that can fail while homeguard still answers, and then hands over to the script.
func (i *Installer) install(ctx context.Context, version string) (err error) {
	defer func() {
		if err != nil {
			_ = os.RemoveAll(i.dir) // a full disk would stop the running homeguard's writes too
		}
	}()
	running := i.opt.Checker.opt.Version
	i.log.Info("updating", "from", running, "to", version)
	if err := os.RemoveAll(i.dir); err != nil {
		return err
	}
	if err := os.MkdirAll(i.dir, 0o700); err != nil {
		return err
	}
	if err := i.download(ctx, version, "new.pkg"); err != nil {
		return err
	}
	// Now: without homeguard the router resolves no names.
	if err := i.download(ctx, running, "old.pkg"); err != nil {
		return err
	}
	if _, err := i.db.ExecContext(ctx, `VACUUM INTO ?`, filepath.Join(i.dir, "app.db")); err != nil {
		return fmt.Errorf("copy the database: %w", err)
	}
	result := filepath.Join(i.dir, resultFile)
	if err := os.WriteFile(result, []byte(installing+" "+version+"\n"), 0o600); err != nil {
		return err
	}
	if err := i.opt.Launch(ctx, i.opt.Script, i.dir, i.opt.Database, version); err != nil {
		return fmt.Errorf("start the installation: %w", err)
	}
	return nil
}

// download fetches the package of a release to name, and checks it against the sum GitHub's API states. That finds a
// broken download, not a release somebody else made in our name.
func (i *Installer) download(ctx context.Context, version, name string) error {
	sum, err := i.sum(ctx, version)
	if err != nil {
		return fmt.Errorf("look up release %s: %w", version, err)
	}
	body, err := i.get(ctx, assetURL+version+"/"+assetName)
	if err != nil {
		return fmt.Errorf("download %s: %w", version, err)
	}
	defer func() { _ = body.Close() }()
	f, err := os.OpenFile(filepath.Join(i.dir, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // our own directory
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(body, maxPackage))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download %s: %w", version, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return fmt.Errorf("the download of %s is damaged, its checksum differs", version)
	}
	return nil
}

// sum returns the SHA-256 of a release's package.
func (i *Installer) sum(ctx context.Context, version string) (string, error) {
	body, err := i.get(ctx, releaseURL+version)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	var release struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxAnswer)).Decode(&release); err != nil {
		return "", errors.New("GitHub's answer cannot be read")
	}
	for _, a := range release.Assets {
		if sum, ok := strings.CutPrefix(a.Digest, "sha256:"); ok && a.Name == assetName {
			return sum, nil
		}
	}
	return "", errors.New("it has no package with a checksum")
}

func (i *Installer) get(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := i.opt.Checker.opt.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GitHub answered with status %d", resp.StatusCode)
	}
	return resp.Body, nil
}

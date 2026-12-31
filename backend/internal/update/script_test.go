package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The commands the script calls, over files in $FAKE: version is the installed package's, up exists while the service
// runs. A package is a file with its version in it.
var fakeCommands = map[string]string{
	"pkg": `case $1 in
query) cat "$FAKE/version" ;;
add)
	new=$(cat "$3")
	echo "add $new" >>"$FAKE/calls"
	[ "$new" != 1 ] || [ ! -e "$FAKE/up" ] || echo "over a running one" >>"$FAKE/calls"
	[ "$new" != "$REFUSED" ] || exit 1
	rm -f "$FAKE/up"
	echo "$new" >"$FAKE/version"
	[ "$new" = "$NOT_STARTED" ] || [ "$new" = "$HALF" ] || touch "$FAKE/up"
	[ "$new" = 1 ] && exit 0
	# What a migration does.
	echo migrated >"$FAKE/app.db"
	echo journal >"$FAKE/app.db-wal"
	[ "$new" != "$HALF" ] || exit 1
	;;
esac`,
	"service": `echo "$1 $2" >>"$FAKE/calls"
case "$1 $2" in
"homeguard onestatus") [ -e "$FAKE/up" ] ;;
"homeguard onestart") touch "$FAKE/up" ;;
"homeguard onestop") [ -n "$HANGS" ] || rm -f "$FAKE/up" ;;
esac`,
	"logger":  `cat >"$FAKE/log"`,
	"timeout": `shift; exec "$@"`,
	// Never the real one: it would kill a homeguard on the machine that runs the tests.
	"pkill": `[ "$*" != "-KILL -x homeguard" ] || rm -f "$FAKE/up"`,
}

const fakeControl = `[ "$1" = check ] && [ -e "$FAKE/up" ] || exit 1
for v in $DEAD; do [ "$v" != "$(cat "$FAKE/version")" ] || exit 1; done`

func TestScript(t *testing.T) {
	src, err := os.ReadFile("../../../packaging/freebsd/opnsense/update.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name             string
		env              []string
		noCopy           bool
		result, version  string
		restored, tidied bool
	}{
		{name: "goes well", result: "ok 2", version: "2", tidied: true},
		{name: "not started by the package", env: []string{"NOT_STARTED=2"}, result: "ok 2", version: "2", tidied: true},
		{name: "refused", env: []string{"REFUSED=2"}, result: "failed 2", version: "1", tidied: true},
		{name: "half installed", env: []string{"HALF=2"}, result: "rolled_back 2", version: "1", restored: true, tidied: true},
		{name: "does not answer", env: []string{"DEAD=2"}, result: "rolled_back 2", version: "1", restored: true, tidied: true},
		{name: "hangs", env: []string{"DEAD=2", "HANGS=1"}, result: "rolled_back 2", version: "1", restored: true, tidied: true},
		{name: "neither answers", env: []string{"DEAD=1 2"}, result: "broken 2", version: "1", restored: true},
		{name: "old package refused", env: []string{"DEAD=2", "REFUSED=1"}, result: "broken 2", version: "2", restored: true},
		{name: "no copy of the database", env: []string{"DEAD=2"}, noCopy: true, result: "broken 2", version: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := t.TempDir()
			write := func(name, content string) {
				t.Helper()
				path := filepath.Join(fake, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o700); err != nil { //nolint:gosec // commands
					t.Fatal(err)
				}
			}
			read := func(name string) string {
				b, _ := os.ReadFile(filepath.Join(fake, name)) //nolint:gosec // the test's own directory
				return strings.TrimSpace(string(b))
			}
			for name, body := range fakeCommands {
				write("bin/"+name, "#!/bin/sh\n"+body+"\n")
			}
			write("update.sh", string(src))
			write("control.sh", fakeControl)
			write("version", "1")
			write("up", "")
			write("app.db", "current")
			write("update/new.pkg", "2")
			write("update/old.pkg", "1")
			if !tc.noCopy {
				write("update/app.db", "snapshot")
			}

			cmd := exec.CommandContext(t.Context(), "/bin/sh", filepath.Join(fake, "update.sh"), //nolint:gosec // the test's own directory
				filepath.Join(fake, "update"), filepath.Join(fake, "app.db"), "2")
			cmd.Env = append([]string{"PATH=" + filepath.Join(fake, "bin") + ":/usr/bin:/bin", "FAKE=" + fake, "UPDATE_PATIENCE=0"}, tc.env...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}

			if got := read("update/result"); got != tc.result {
				t.Errorf("result %q, want %q\n%s", got, tc.result, read("log"))
			}
			if got := read("version"); got != tc.version {
				t.Errorf("version %s is installed, want %s", got, tc.version)
			}
			if _, err := os.Stat(filepath.Join(fake, "up")); err != nil {
				t.Error("homeguard does not run")
			}
			_, err := os.Stat(filepath.Join(fake, "update/old.pkg"))
			if tidied := err != nil; tidied != tc.tidied {
				t.Errorf("tidied up: %v, want %v", tidied, tc.tidied)
			}
			if tc.restored {
				if got := read("app.db"); got != "snapshot" {
					t.Errorf("the old release got the database %q", got)
				}
				if _, err := os.Stat(filepath.Join(fake, "app.db-wal")); err == nil {
					t.Error("the journal of the new release's database is still there")
				}
				if calls := read("calls"); strings.Contains(calls, "over a running one") {
					t.Errorf("the old package went over a running homeguard:\n%s", calls)
				}
			}
		})
	}
}

package httpapi

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/backup"
)

// backupJSON is about the smallest configuration there is.
const backupJSON = `{"version":2,
	"lists":{"catalogue":[],"own":[],"allow":[],"block":["ads.example"],
		"policies":[{"name":"Home","default":true,"allow":[],"block":[],"safeSearch":false,"youtube":"","lists":[]}]},
	"dns":{"settings":{"rateLimit":20,"rateLimitExempt":[],"cacheSize":100,"cacheMinTtl":0,"cacheMaxTtl":600,
		"cacheOptimistic":true,"keepQueriesDays":7,"keepHistoryDays":30},
		"rewrites":[],"upstreams":["192.0.2.9"]},
	"behaviour":{"sensitivity":"normal","digestHour":8,"rdap":true,"weeklySummary":true},
	"devices":[],"channels":[]}`

// A file from a release that had decoy names still comes back.
func TestBackup_withDecoys(t *testing.T) {
	f := signedIn(t)
	file := strings.Replace(backupJSON, `"rewrites":[]`,
		`"rewrites":[{"domain":"nas.example","answer":"192.0.2.1"}],"decoys":["trap.example"]`, 1)
	f.call("POST", "backup", file, 200)
	if rec := f.call("GET", "backup", "", 200).Body.String(); !strings.Contains(rec, "nas.example") ||
		strings.Contains(rec, "decoy") {
		t.Errorf("backup = %s", rec)
	}
}

// Restored devices can be checked before they ask.
func TestBackup_devicesAreListedBeforeTheyAsk(t *testing.T) {
	f := signedIn(t)
	file := strings.Replace(backupJSON, `"lists":[]}]`,
		`"lists":[]},{"name":"Kids","allow":[],"block":[],"safeSearch":true,"youtube":"strict","lists":[]}]`, 1)
	f.call("POST", "backup", strings.Replace(file, `"devices":[]`, `"devices":[
		{"mac":"02:00:00:00:00:0a","addresses":["192.168.1.20"],"name":"Tablet","nameOwner":true,"policy":"Kids"},
		{"mac":"","addresses":["192.168.1.21"],"name":"TV","nameOwner":true,"policy":"Home"}]`, 1), 200)
	listed := func() (names []string) {
		for _, d := range get[devicesBody](f, "devices").Devices {
			names = append(names, d.Name)
		}
		return names
	}
	names := listed()
	slices.Sort(names)
	if want := []string{"TV", "Tablet"}; !slices.Equal(names, want) {
		t.Errorf("devices = %q before one asked, want %q", names, want)
	}
	if o := get[overviewBody](f, "overview"); o.LearningDevices+o.WatchedDevices != 0 {
		t.Errorf("overview counts %d devices", o.LearningDevices+o.WatchedDevices)
	}

	f.now = t0.Add(time.Minute)
	_, err := f.devices.Resolve(t.Context(), netip.MustParseAddr("192.168.1.20"), f.now)
	f.ok(err)
	if got, want := listed(), []string{"Tablet", "TV"}; !slices.Equal(got, want) {
		t.Fatalf("devices = %q, want %q: the one that asked first", got, want)
	}
	kids := f.policies()[1]
	if d := get[devicesBody](f, "devices").Devices[0]; d.Policy != kids.ID || kids.Name != "Kids" ||
		!d.FirstSeen.Equal(f.now) || !d.LastSeen.Equal(f.now) {
		t.Errorf("device = %+v, want the tablet of %+v, first seen now", d, kids)
	}
}

func TestBackup(t *testing.T) {
	f := signedIn(t)
	f.household()
	f.call("PUT", "devices/1/name", `{"name":"Laptop"}`, 204)
	f.call("POST", "channels", `{"name":"phone","url":"ntfy://alice:s3cretpass@ntfy.example/t0pic-name"}`, 201)

	rec := f.call("GET", "backup", "", 200)
	for name, want := range map[string]string{
		"Content-Type": "application/json", "Cache-Control": "no-store",
		"Content-Disposition": `attachment; filename="backup-2026-03-01.json"`,
	} {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	file := rec.Body.String()
	if !strings.Contains(file, "https://192.0.2.1/key/dns-query") || strings.Contains(file, "ntfy.example") {
		t.Errorf("backup = %s", file)
	}

	// From here on every answer is one that must not hold a key.
	f.bodies.Reset()
	const nothing = `{"skippedChannels":[],"skippedLists":[],"skippedServices":[],"skippedDevices":[],"notReloaded":[]}`
	if got := strings.TrimSpace(f.call("POST", "backup", backupJSON, 200).Body.String()); got != nothing {
		t.Errorf("report = %s, want %s", got, nothing)
	}
	if us := get[upstreamsBody](f, "upstreams").Upstreams; len(us) != 1 || us[0].Address != "192.0.2.9:53" {
		t.Errorf("upstreams = %+v", us)
	}
	if got := get[rulesBody](f, "rules").Block; !slices.Equal(got, []string{"ads.example"}) {
		t.Errorf("block = %q", got)
	}
	if is := get[incidentsBody](f, "incidents?state=all").Incidents; len(is) != 2 {
		t.Errorf("%d incidents left of 2", len(is))
	}
	f.call("POST", "backup", file, 200)
	if cs := get[channelsBody](f, "channels").Channels; len(cs) != 1 || cs[0].Service != "ntfy" {
		t.Errorf("channels = %+v", cs)
	}

	for body, want := range map[string]string{
		strings.Replace(file, "https://192.0.2.1/key/", "https://dns.example/key/", 1): "upstream 1: ",
		strings.Replace(file, `"version":2`, `"version":3`, 1):                         "version 3 is unknown",
		strings.Replace(file, `"name":"phone"`, `"name":""`, 1):                        `channel 1 "": `,
	} {
		if got := f.call("POST", "backup", body, 400).Body.String(); !strings.Contains(got, strings.ReplaceAll(want, `"`, `\"`)) {
			t.Errorf("error = %s, want %q in it", got, want)
		}
	}
	foreign := parse[backup.Document](t, rec)
	enc := foreign.Channels[0].URLEnc
	r := parse[backup.Report](t, f.call("POST", "backup", strings.Replace(file, enc, "AAAA"+enc[4:], 1), 200))
	if !slices.Equal(r.SkippedChannels, []string{"phone"}) {
		t.Errorf("report = %+v", r)
	}
	for _, s := range []string{"s3cretpass", "t0pic-name", "/key/", enc} {
		if strings.Contains(f.bodies.String(), s) || strings.Contains(f.log.String(), s) {
			t.Errorf("%q got out", s)
		}
	}
}

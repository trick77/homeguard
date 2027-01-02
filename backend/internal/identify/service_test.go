package identify

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/store"
)

type fixture struct {
	*Service
	t      *testing.T
	db     *sql.DB
	now    time.Time
	answer Result
	asked  []int64
	during func(id int64) // while a device is asked
	kind   string         // the model's answer
	err    error
	models int // how often it was asked
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{t: t, db: st.DB, now: time.UnixMilli(1_800_000_000_000)}
	f.Service = NewService(Options{
		DB: st.DB, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return f.now },
		Ask: func(_ context.Context, id int64, _ []netip.Addr) (Result, error) {
			f.asked = append(f.asked, id)
			if f.during != nil {
				f.during(id)
			}
			return f.answer, nil
		},
		Still:  func(_ context.Context, _ int64, ips []netip.Addr) ([]netip.Addr, error) { return ips, nil },
		Vendor: func(string) (string, bool) { return "", false },
		Kind: func(context.Context, string, Evidence) (string, error) {
			f.models++
			return f.kind, f.err
		},
	})
	return f
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.t.Context(), query, args...); err != nil {
		f.t.Fatal(err)
	}
}

// device adds one seen just now.
func (f *fixture) device(id int64, ip, name string, owner bool) {
	f.t.Helper()
	f.exec(`INSERT INTO device (id, name, name_owner, first_seen, last_seen) VALUES (?, ?, ?, 1, 1)`, id, name, owner)
	f.exec(`INSERT INTO device_addr (ip, device_id, last_seen) VALUES (?, ?, ?)`, ip, id, f.now.UnixMilli())
}

// looked runs a round and returns whom it asked.
func (f *fixture) looked() []int64 {
	f.t.Helper()
	f.asked = nil
	if err := f.round(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
	return f.asked
}

// pass lets time go by; the devices are still around.
func (f *fixture) pass(d time.Duration) {
	f.now = f.now.Add(d)
	f.exec(`UPDATE device_addr SET last_seen = ? WHERE last_seen > 1`, f.now.UnixMilli())
}

func (f *fixture) found(id int64) Found {
	f.t.Helper()
	got, err := f.Found(f.t.Context(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	return got
}

var tv = Result{Answered: true, Claims: []Claim{{SourceUPnP, "Den", "Acme", "Smart TV"}}}

func TestRound_whom(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.device(2, "192.0.2.2", "Kitchen", true)
	f.device(3, "192.0.2.3", "deco.home", false)
	f.device(4, "127.0.0.1", "", false)
	f.device(5, "192.0.2.5", "", false)
	f.exec(`UPDATE device_addr SET last_seen = 1 WHERE device_id = 5`) // long gone
	if got := f.looked(); !slices.Equal(got, []int64{1, 3}) {
		t.Errorf("looked at %v, want those the owner has not named", got)
	}
}

// The wait grows while nothing comes of it, and is long once the device is identified.
func TestRound_when(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	for _, wait := range []time.Duration{0, lookEvery, 2 * lookEvery, 4 * lookEvery} {
		if wait > 0 {
			f.pass(wait - time.Second)
			if got := f.looked(); len(got) != 0 {
				t.Errorf("looked again before %v", wait)
			}
			f.pass(time.Second)
		}
		if got := f.looked(); len(got) != 1 {
			t.Errorf("not looked at after %v", wait)
		}
	}
	f.exec(`UPDATE device_guess SET tries = 5000`)
	f.pass(againAfter)
	f.answer = tv
	if got := f.looked(); len(got) != 1 {
		t.Error("not looked at after a day")
	}
	if got, want := f.found(1).Guess, (Guess{"Acme Smart TV", "tv", SourceUPnP}); got != want {
		t.Errorf("guess = %+v, want %+v", got, want)
	}
	f.pass(knownFor - time.Second)
	if got := f.looked(); len(got) != 0 {
		t.Error("looked again at one that is identified")
	}
	f.pass(time.Second)
	if got := f.looked(); len(got) != 1 {
		t.Error("not looked at after a month")
	}
}

func TestLook_asleepKeepsWhatItSaid(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.answer = tv
	f.looked()
	f.answer = Result{}
	look, err := f.Identify(t.Context(), 1)
	if err != nil || look.Evidence.Answered || len(look.Evidence.Claims) != 0 {
		t.Errorf("this time: %+v, %v, want no answer", look.Evidence, err)
	}
	if got := f.found(1); got.Guess.Kind != "tv" || !got.Evidence.Answered || !slices.Equal(got.Evidence.Claims, tv.Claims) {
		t.Errorf("stored = %+v, want what it said before", got)
	}
}

func TestLook_model(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.kind = "speaker"
	f.looked()
	if f.models != 0 {
		t.Fatal("the model was asked about nothing")
	}
	f.answer = Result{Answered: true, Claims: []Claim{{SourceUPnP, "", "Acme", "Z9"}}}
	look := func(want Guess, models int) {
		t.Helper()
		f.pass(knownFor)
		f.looked()
		if got := f.found(1).Guess; got != want || f.models != models {
			t.Errorf("guess = %+v after %d calls, want %+v after %d", got, f.models, want, models)
		}
	}
	speaker := Guess{"Acme Z9", "speaker", SourceUPnP}
	look(speaker, 1)
	look(speaker, 1) // nothing new
	f.answer.Claims = []Claim{{SourceUPnP, "", "Acme", "Z10"}}
	f.kind, f.err = "", errors.New("down")
	look(Guess{"Acme Z10", "speaker", SourceUPnP}, 2)
	f.kind, f.err = store.DeviceKindOther, nil
	look(Guess{"Acme Z10", "", SourceUPnP}, 3)
	// Not twice a day, whatever is new.
	f.answer.Claims = []Claim{{SourceUPnP, "", "Acme", "Z11"}}
	f.exec(`UPDATE device_guess SET asked_at = 0`)
	if got := f.looked(); len(got) != 1 || f.models != 3 {
		t.Errorf("looked at %v, the model was asked %d times", got, f.models)
	}
	// A click asks the device alone.
	f.pass(modelEvery)
	if _, err := f.Identify(t.Context(), 1); err != nil || f.models != 3 {
		t.Errorf("with a click: asked %d times, %v", f.models, err)
	}
	// Known by the rules: no question for the model.
	f.answer = tv
	look(Guess{"Acme Smart TV", "tv", SourceUPnP}, 3)
}

// unknownModel is an answer the rules find no kind in.
var unknownModel = Result{Answered: true, Claims: []Claim{{SourceUPnP, "", "Acme", "Z9"}}}

func TestLook_kindOfTheModelIsAKind(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.answer, f.kind = unknownModel, "speaker"
	f.looked()
	f.pass(againAfter)
	if got := f.looked(); len(got) != 0 {
		t.Error("looked again after a day at one the model identified")
	}
	f.pass(guessedFor - againAfter)
	if got := f.looked(); len(got) != 1 {
		t.Error("not looked again after a week")
	}
}

func TestLook_partialAnswer(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.answer = Result{Answered: true, Ports: []Port{{80, ""}, {9100, ""}}}
	f.looked()
	f.answer.Ports = []Port{{80, ""}}
	// It may doze. What it never says again is gone in the end: another system may be on it.
	for i := range maxCarried + 1 {
		want := "printer"
		if i == maxCarried {
			want = ""
		}
		f.pass(knownFor)
		f.looked()
		if got := f.found(1); got.Guess.Kind != want {
			t.Errorf("look %d: %+v, want kind %q", i, got, want)
		}
	}
}

// The UI counts on lists: a null there takes the whole page down.
func TestLook_silentDeviceHasEmptyLists(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	for range 2 { // without and with an earlier look
		f.looked()
		var evidence string
		if err := f.db.QueryRowContext(t.Context(), `SELECT evidence FROM device_guess`).Scan(&evidence); err != nil {
			t.Fatal(err)
		}
		for _, list := range []string{"claims", "services", "ports", "hints", "domains"} {
			if !strings.Contains(evidence, `"`+list+`":[]`) {
				t.Errorf("%s is no empty list in %s", list, evidence)
			}
		}
		f.pass(againAfter)
	}
}

// The query log forgets what told the device, whether it answers or not.
func TestLook_hintsStay(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.answer = unknownModel
	f.looked()
	hints := []Hint{{Hint: "Ubuntu"}}
	r, err := f.stored(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	r.Evidence.Hints = hints
	if err := f.write(t.Context(), 1, r); err != nil {
		t.Fatal(err)
	}
	for range maxCarried + 2 {
		f.pass(knownFor)
		f.looked()
		if got := f.found(1).Evidence.Hints; !slices.Equal(got, hints) {
			t.Fatalf("hints = %+v, want %+v", got, hints)
		}
	}
}

func TestEvidenceWith_hintsOfAnotherSystem(t *testing.T) {
	windows, ubuntu := []Hint{{Hint: "Windows or Xbox"}}, []Hint{{Hint: "Ubuntu"}}
	if got := (Evidence{Hints: ubuntu}).with(Evidence{Hints: windows}).Hints; !slices.Equal(got, ubuntu) {
		t.Errorf("hints = %+v", got)
	}
	if got := (Evidence{}).with(Evidence{Hints: windows}).Hints; !slices.Equal(got, windows) {
		t.Errorf("hints once the query log forgot = %+v", got)
	}
}

func TestLook_clockSetBack(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.looked()
	f.pass(-365 * 24 * time.Hour)
	f.answer = tv
	if got := f.looked(); len(got) != 1 || f.found(1).Guess.Kind != "tv" {
		t.Errorf("looked at %v, stored %+v", got, f.found(1))
	}
}

func TestHear_failedWrite(t *testing.T) {
	f := newFixture(t)
	const mac = "02:00:00:00:00:52"
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f.hear(ctx, mac, DHCP{Hostname: "cam"})
	f.hear(t.Context(), mac, DHCP{Hostname: "cam"})
	var n int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM dhcp_seen`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d requests stored, %v, want the second one", n, err)
	}
}

// A model that was not asked is asked the next time, one that failed a day later.
func TestLook_modelNotAsked(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.answer, f.err = unknownModel, ErrNotAsked
	f.looked()
	f.pass(lookEvery)
	f.err, f.kind = nil, "speaker"
	f.looked()
	if got := f.found(1).Guess.Kind; f.models != 2 || got != "speaker" {
		t.Errorf("kind = %q after %d questions", got, f.models)
	}
}

func TestLook_halfAsleepKeepsWhatItSaid(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.answer = tv
	f.looked()
	f.pass(knownFor)
	f.answer = Result{Answered: true, Claims: []Claim{{SourceWeb, "", "", "nginx"}}}
	f.looked()
	if got := f.found(1); got.Guess.Kind != "tv" || len(got.Evidence.Claims) != 2 {
		t.Errorf("stored = %+v, want both", got)
	}
}

// Only the connection tells the router whose address it is now.
func TestLook_addressOfAnother(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.answer = tv
	f.answer.Asked = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	f.opt.Still = func(_ context.Context, _ int64, ips []netip.Addr) ([]netip.Addr, error) {
		if len(f.asked) > 0 {
			return nil, nil
		}
		return ips, nil
	}
	f.looked()
	if got := f.found(1); len(f.asked) != 1 || got.Guess != (Guess{}) || got.Evidence.Answered {
		t.Errorf("stored = %+v, want nothing of the other device", got)
	}
}

func TestLook_clickDuringTheModel(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.answer = unknownModel
	f.opt.Kind = func(context.Context, string, Evidence) (string, error) {
		f.models++
		f.now = f.now.Add(time.Second)
		f.answer = tv
		if _, err := f.Identify(t.Context(), 1); err != nil {
			t.Error(err)
		}
		return "speaker", nil
	}
	f.looked()
	if got := f.found(1).Guess; got.Kind != "tv" {
		t.Errorf("guess = %+v, want that of the click", got)
	}
	var asked bool
	if err := f.db.QueryRowContext(t.Context(), `SELECT model_at IS NOT NULL FROM device_guess`).Scan(&asked); err != nil || !asked {
		t.Errorf("the model's question is noted: %v, %v", asked, err)
	}
}

func TestHear_full(t *testing.T) {
	f := newFixture(t)
	f.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO dhcp_seen (mac, hostname, vendor_class, params, seen_at) SELECT 'made up ' || i, '', '', '', i FROM n`, maxHeard)
	const mac = "02:00:00:00:00:52"
	f.hear(t.Context(), mac, DHCP{Hostname: "cam"})
	var n, own, oldest int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*), sum(mac = ?), sum(mac = 'made up 1') FROM dhcp_seen`, mac).
		Scan(&n, &own, &oldest); err != nil || n != maxHeard || own != 1 || oldest != 0 {
		t.Errorf("%d rows, %d of the new one, %d of the oldest, %v", n, own, oldest, err)
	}
}

// What recognises a device and what rates its signals never comes from its own answers.
func TestLook_touchesNothingElse(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	state := func() (out []string) {
		t.Helper()
		for _, q := range []string{
			`SELECT json_array(name, auto_name, name_owner, name_checked_at, kind, kind_at, mac, same_as, policy_id, frozen_at,
				banned_at, muted_until, learned_at) FROM device`,
			`SELECT (SELECT count(*) FROM device_claim) || ' ' || (SELECT count(*) FROM signal) || ' ' ||
				(SELECT count(*) FROM incident) || ' ' || (SELECT count(*) FROM device_mac)`,
		} {
			var s string
			if err := f.db.QueryRowContext(t.Context(), q).Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	before := state()
	f.answer, f.kind = Result{Answered: true, Claims: []Claim{{SourceUPnP, "Jan's Mac", "Acme", "Z9"}}}, "computer"
	f.looked()
	if f.found(1).Guess.Kind != "computer" {
		t.Fatal("no guess was made")
	}
	if after := state(); !reflect.DeepEqual(after, before) {
		t.Errorf("state = %v, was %v", after, before)
	}
}

func TestLook_goneMeanwhile(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	f.answer = tv
	f.during = func(int64) { f.exec(`DELETE FROM device WHERE id = 1`) }
	f.looked()
	var n int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM device_guess`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d guesses, %v, want none", n, err)
	}
	if _, err := f.Found(t.Context(), 1); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("found = %v", err)
	}
}

func TestHear(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	const mac = "02:00:00:00:00:52"
	f.exec(`INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined) VALUES (?, 1, 1, 1, 'seen')`, mac)
	f.hear(t.Context(), mac, DHCP{Hostname: "old"})
	f.hear(t.Context(), mac, DHCP{Hostname: "cam", VendorClass: "MSFT 5.0"})
	f.looked()
	if got := f.found(1); got.Guess.Source != SourceDHCP || got.Evidence.DHCP == nil || got.Evidence.DHCP.Hostname != "cam" {
		t.Errorf("found = %+v", got)
	}
	f.now = f.now.Add(heardFor + time.Second)
	if err := f.forget(t.Context()); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM dhcp_seen`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d requests left, %v", n, err)
	}
}

// Off: nobody is asked and nobody listens, until it is switched on, and again once it is switched off.
func TestRun_switch(t *testing.T) {
	f := newFixture(t)
	f.device(1, "192.0.2.1", "", false)
	asked, listens, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	f.during = func(int64) { asked <- struct{}{} }
	f.opt.Interfaces = func(context.Context) ([]int, error) { return []int{1}, nil }
	f.opt.Listen = func(ctx context.Context, _ int, _ func(string, DHCP)) error {
		listens <- struct{}{}
		<-ctx.Done()
		stopped <- struct{}{}
		return nil
	}
	set := func(on bool) {
		t.Helper()
		if err := f.SetEnabled(t.Context(), on); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	set(false)
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	set(true)
	waittest.Recv(t, "listening", listens)
	set(false)
	waittest.Recv(t, "no longer listening", stopped)
	set(true)
	waittest.Recv(t, "listening again", listens)
	cancel()
	waittest.Recv(t, "stopped", stopped)
	waittest.Done(t, "run returned", done)
	select {
	case <-asked:
		t.Error("asked ahead of the first round")
	default:
	}
}

func TestWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start, wake := time.Now(), make(chan struct{}, 1)
		if wait(t.Context(), time.Minute, wake) || time.Since(start) != time.Minute {
			t.Errorf("waited %v", time.Since(start))
		}
		wake <- struct{}{}
		if !wait(t.Context(), time.Minute, wake) || time.Since(start) != time.Minute {
			t.Errorf("woken after %v", time.Since(start)-time.Minute)
		}
	})
}

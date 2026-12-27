package traffic

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/homeguard/internal/sim/world"
)

// question is one recorded Ask.
type question struct {
	at    time.Duration // since the start of the run
	from  *world.Device
	name  string
	qtype uint16
	tcp   bool
}

// recorder is an Asker without a network, and the log of the run.
type recorder struct {
	start time.Time
	err   error // the answer to every question

	mu        sync.Mutex
	questions []question
	lines     []string
}

func (r *recorder) Ask(_ context.Context, from *world.Device, name string, qtype uint16, tcp bool) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.questions = append(r.questions, question{time.Since(r.start), from, name, qtype, tcp})
	return dns.RcodeSuccess, r.err
}

func (r *recorder) logf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

// asked returns the questions for which match is true, in the order they came.
func (r *recorder) asked(match func(question) bool) []question {
	var found []question
	for _, q := range r.questions {
		if match(q) {
			found = append(found, q)
		}
	}
	return found
}

func (r *recorder) askedFor(names ...string) []question {
	return r.asked(func(q question) bool { return slices.Contains(names, q.name) })
}

// logged returns the lines that begin with prefix.
func (r *recorder) logged(prefix string) []string {
	var found []string
	for _, line := range r.lines {
		if strings.HasPrefix(line, prefix) {
			found = append(found, line)
		}
	}
	return found
}

func newWorld(t *testing.T) *world.World {
	t.Helper()
	w, err := world.New(1, 10)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// record runs o for a time on a fake clock; every question gets the answer err.
func record(t *testing.T, o Options, lasts time.Duration, err error) *recorder {
	t.Helper()
	rec := &recorder{err: err}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		rec.start = time.Now()
		o.Asker, o.Logf = rec, rec.logf
		ended := make(chan error, 1)
		go func() { ended <- Run(ctx, o) }()
		time.Sleep(lasts)
		cancel()
		if err := <-ended; err != nil {
			t.Errorf("Run = %v", err)
		}
	})
	return rec
}

// wantOnce checks that the laptop asked every name exactly once, in the time from..to.
func wantOnce(t *testing.T, w *world.World, got []question, names []string, from, to time.Duration) {
	t.Helper()
	if len(got) != len(names) {
		t.Fatalf("%d questions, want %d", len(got), len(names))
	}
	seen := map[string]bool{}
	for _, q := range got {
		if seen[q.name] || q.from != w.Laptop() || q.qtype != dns.TypeA || q.at < from || q.at > to {
			t.Errorf("unexpected question at %s from %s: %s", q.at, q.from.Name, q.name)
		}
		seen[q.name] = true
	}
}

func TestRun_scenarios(t *testing.T) {
	w := newWorld(t)
	s := w.Scenarios
	rec := record(t, Options{World: w, Scenarios: DefaultScenarios(), Seed: 1}, 150*time.Minute, nil)

	t.Run("beacon", func(t *testing.T) {
		got := rec.askedFor(s.Beacon)
		if len(got) < 25 {
			t.Fatalf("%d questions, want at least 25", len(got))
		}
		if got[0].at != 10*time.Second {
			t.Errorf("first at %s", got[0].at)
		}
		var jitter bool
		for i, q := range got {
			if q.from != w.TV() || q.qtype != dns.TypeA || q.tcp {
				t.Errorf("asked by %s, type %d, tcp %v", q.from.Name, q.qtype, q.tcp)
			}
			if i == 0 {
				continue
			}
			off := q.at - got[i-1].at - 5*time.Minute
			if off.Abs() > 2*time.Second {
				t.Errorf("gap off by %s", off)
			}
			jitter = jitter || off != 0
		}
		if !jitter {
			t.Error("no jitter")
		}
	})
	t.Run("repeated", func(t *testing.T) {
		for _, c := range []struct {
			name       string
			from       *world.Device
			first, gap time.Duration
			count      int
		}{
			{s.Threat, w.Phone(), 30 * time.Second, 2 * time.Minute, 75},
			{s.NewDestination, w.Sensor(), time.Minute, 10 * time.Minute, 15},
		} {
			got := rec.askedFor(c.name)
			if len(got) != c.count {
				t.Errorf("%s: %d questions, want %d", c.name, len(got), c.count)
			}
			for i, q := range got {
				if want := c.first + time.Duration(i)*c.gap; q.at != want || q.from != c.from || q.qtype != dns.TypeA {
					t.Errorf("%s: question %d at %s from %s, want %s", c.name, i, q.at, q.from.Name, want)
				}
			}
		}
	})
	t.Run("once", func(t *testing.T) {
		wantOnce(t, w, rec.askedFor(s.NXDomains...), s.NXDomains, 90*time.Second, 270*time.Second)
		wantOnce(t, w, rec.askedFor(s.LookupNames...), s.LookupNames, 120*time.Second, 300*time.Second)
	})
	t.Run("quiet devices", func(t *testing.T) {
		for _, q := range rec.asked(func(q question) bool { return q.from.Quiet }) {
			if !slices.Contains(q.from.Names, q.name) && (q.from != w.Sensor() || q.name != s.NewDestination) {
				t.Errorf("%s asked %s", q.from.Name, q.name)
			}
		}
	})
	t.Run("ads", func(t *testing.T) {
		ads := rec.askedFor(w.AdNames...)
		all := rec.asked(func(q question) bool { return !q.from.Quiet })
		if share := float64(len(ads)) / float64(len(all)); share < 0.06 || share > 0.10 {
			t.Errorf("share of ads %.3f, want about 0.08", share)
		}
		for _, q := range ads {
			if q.from.Quiet {
				t.Errorf("%s asked %s", q.from.Name, q.name)
			}
		}
	})
	t.Run("log", func(t *testing.T) {
		phone := fmt.Sprintf("threat: %s (%s) asks %s: expect ", w.Phone().Name, w.Phone().Addr, s.Threat)
		if got := rec.logged(phone); len(got) != 1 {
			t.Errorf("%d lines %q, want 1 in %q", len(got), phone, rec.lines)
		}
		for scenario, want := range map[string]int{
			Ads: 1, Threat: 1, NewDestination: 1, NXBurst: 2, LookupData: 2, Beacon: 1, Flood: 0, "failed": 0,
		} {
			if got := rec.logged(scenario); len(got) != want {
				t.Errorf("%s: logged %q, want %d lines", scenario, got, want)
			}
		}
	})
}

func TestRun_baseline(t *testing.T) {
	w := newWorld(t)
	rec := record(t, Options{World: w, Seed: 1}, 150*time.Minute, nil)

	types := map[uint16]float64{}
	var tcp float64
	perDevice := map[*world.Device]int{}
	for _, q := range rec.questions {
		if !slices.Contains(q.from.Names, q.name) {
			t.Errorf("%s asked %s", q.from.Name, q.name)
		}
		types[q.qtype]++
		perDevice[q.from]++
		if q.tcp {
			tcp++
		}
	}
	all := float64(len(rec.questions))
	for what, c := range map[string]struct{ got, want float64 }{
		"A": {types[dns.TypeA], 0.6}, "AAAA": {types[dns.TypeAAAA], 0.3}, "HTTPS": {types[dns.TypeHTTPS], 0.1},
		"TCP": {tcp, 0.05},
	} {
		if share := c.got / all; share < c.want-0.02 || share > c.want+0.02 {
			t.Errorf("share of %s %.3f, want about %.2f", what, share, c.want)
		}
	}
	for _, d := range w.All() {
		want := 2250 // 150 minutes, one every 4 s
		if d.Quiet {
			want = 150
		}
		if got := perDevice[d]; got < want*2/3 || got > want*4/3 {
			t.Errorf("%s asked %d times, want about %d", d.Name, got, want)
		}
	}
	if len(rec.lines) != 0 {
		t.Errorf("logged %q", rec.lines)
	}
}

func TestRun_rateIsForTheBaselineOnly(t *testing.T) {
	w := newWorld(t)
	o := Options{World: w, Scenarios: []string{Threat}, Seed: 1}
	count := map[float64]int{}
	for _, rate := range []float64{-1, 1, 4} {
		o.Rate = rate
		rec := record(t, o, 30*time.Minute, nil)
		count[rate] = len(rec.questions)
		if got := rec.askedFor(w.Scenarios.Threat); len(got) != 15 || got[0].at != 30*time.Second {
			t.Errorf("rate %v: %d questions for the threat, want 15 from 30s on", rate, len(got))
		}
	}
	if count[-1] != count[1] {
		t.Errorf("rate -1 gave %d questions, rate 1 %d", count[-1], count[1])
	}
	if times := float64(count[4]) / float64(count[1]); times < 3.5 || times > 4.5 {
		t.Errorf("rate 4 gave %.1f times the questions of rate 1", times)
	}
}

func TestRun_flood(t *testing.T) {
	w := newWorld(t)
	rec := record(t, Options{World: w, Scenarios: []string{Flood}}, 2*time.Minute, nil)
	got := rec.asked(func(q question) bool { return strings.HasSuffix(q.name, "."+w.Scenarios.FloodDomain) })
	names := map[string]bool{}
	for _, q := range got {
		names[q.name] = true
		if q.from != w.Laptop() || q.qtype != dns.TypeA || q.tcp || q.at < time.Minute {
			t.Fatalf("unexpected question at %s from %s: %s", q.at, q.from.Name, q.name)
		}
	}
	if len(got) != 20_000 || len(names) != 20_000 {
		t.Errorf("%d questions for %d names, want 20000 each", len(got), len(names))
	}
	if lines := rec.logged(Flood); len(lines) != 2 {
		t.Errorf("logged %q, want the start and the end", lines)
	}
}

func TestRun_goesOnWhenQuestionsFail(t *testing.T) {
	w := newWorld(t)
	o := Options{World: w, Scenarios: []string{Beacon}, Seed: 1}
	rec := record(t, o, time.Hour, errors.New("no route"))
	if got := rec.askedFor(w.Scenarios.Beacon); len(got) < 11 {
		t.Errorf("%d questions for the beacon, want at least 11", len(got))
	}
	lines := rec.logged("failed questions: ")
	if want := 1 + len(rec.questions)/100; len(lines) != want {
		t.Fatalf("%d lines for %d failures, want %d", len(lines), len(rec.questions), want)
	}
	if !strings.HasPrefix(lines[0], "failed questions: 1,") || !strings.HasSuffix(lines[0], "no route") {
		t.Errorf("first line %q", lines[0])
	}
}

func TestRun_refusesBadOptions(t *testing.T) {
	w := newWorld(t)
	for what, o := range map[string]Options{
		"no world":         {Asker: &recorder{}},
		"no asker":         {World: w},
		"unknown scenario": {World: w, Asker: &recorder{}, Scenarios: []string{Threat, "storm"}},
	} {
		if err := Run(waittest.Context(t), o); err == nil {
			t.Errorf("%s: no error", what)
		}
	}
}

func TestParseScenarios(t *testing.T) {
	for in, want := range map[string][]string{
		"":                      {Ads, Threat, NewDestination, NXBurst, LookupData, Beacon},
		"none":                  {},
		"all":                   {Ads, Threat, NewDestination, NXBurst, LookupData, Beacon, Flood},
		"flood":                 {Flood},
		" threat , ads,threat ": {Threat, Ads},
	} {
		if got, err := ParseScenarios(in); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"storm", "ads,storm", "ads,", "ads,none"} {
		_, err := ParseScenarios(in)
		if err == nil {
			t.Errorf("%q passed", in)
			continue
		}
		for _, name := range allScenarios() {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("%q: the error does not name %s: %v", in, name, err)
			}
		}
	}
}

// listen serves h on one free port, UDP and TCP, and returns its address.
func listen(t *testing.T, h dns.Handler) string {
	t.Helper()
	var (
		pc net.PacketConn
		l  net.Listener
	)
	// The UDP port the kernel picks may be taken on TCP: another try gets another one.
	for try := 0; ; try++ {
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		_ = pc.Close()
		if try == 20 {
			t.Fatal(err)
		}
	}
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: l, Handler: h}} {
		go func() { _ = s.ActivateAndServe() }()
	}
	t.Cleanup(func() { _ = pc.Close(); _ = l.Close() })
	return pc.LocalAddr().String()
}

func TestAsker_sendsFromTheDevicesAddress(t *testing.T) {
	w := newWorld(t)
	for _, d := range w.Devices[:3] {
		if err := Probe(d.Addr); err != nil {
			t.Skipf("this host has no such source address: %v", err)
		}
	}
	type seen struct {
		from     string
		question dns.Question
	}
	got := make(chan seen, 1)
	addr := listen(t, dns.HandlerFunc(func(rw dns.ResponseWriter, r *dns.Msg) {
		got <- seen{rw.RemoteAddr().Network() + " " + rw.RemoteAddr().String(), r.Question[0]}
		_ = rw.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
	}))
	a := NewAsker(addr, "").(*asker)
	a.timeout = waittest.HangGuard // not to fire on a busy machine
	for _, c := range []struct {
		from  *world.Device
		qtype uint16
		tcp   bool
	}{
		{w.Devices[0], dns.TypeA, false},
		{w.Devices[1], dns.TypeAAAA, false},
		{w.Devices[2], dns.TypeHTTPS, false},
		{w.Devices[0], dns.TypeA, true},
	} {
		rcode, err := a.Ask(waittest.Context(t), c.from, "www.a.example", c.qtype, c.tcp)
		if err != nil || rcode != dns.RcodeNameError {
			t.Fatalf("Ask from %s = %d, %v", c.from.Addr, rcode, err)
		}
		s := waittest.Recv(t, "question at the server", got)
		want := "udp " + c.from.Addr.String() + ":"
		if c.tcp {
			want = "tcp " + c.from.Addr.String() + ":"
		}
		if !strings.HasPrefix(s.from, want) {
			t.Errorf("came from %s, want %s", s.from, want)
		}
		if s.question.Name != "www.a.example." || s.question.Qtype != c.qtype {
			t.Errorf("asked %v", s.question)
		}
	}
}

func TestAsker_endsWithTheContext(t *testing.T) {
	asked := make(chan struct{}, 1)
	addr := listen(t, dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) { asked <- struct{}{} })) // never answers
	// Far above the hang guard: only the context can end the wait.
	a := &asker{server4: addr, timeout: time.Hour}
	d := &world.Device{Name: "host", Addr: netip.MustParseAddr("127.0.0.1")}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		_, err := a.Ask(ctx, d, "a.example", dns.TypeA, false)
		ended <- err
	}()
	waittest.Done(t, "question at the server", asked)
	cancel()
	if err := waittest.Recv(t, "end of the question", ended); !errors.Is(err, context.Canceled) {
		t.Errorf("Ask = %v, want canceled", err)
	}
}

func TestProbe(t *testing.T) {
	if err := Probe(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Error(err)
	}
	if err := Probe(netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Error("an address of no interface passed")
	}
}

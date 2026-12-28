package world

import (
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/behaviour"
)

const day = 24 * time.Hour

// asked is a question of the mix with its time since the start.
type asked struct {
	Question
	at time.Duration
}

func newMix(w *World, d *Device, seed uint64) *Mix {
	return w.NewMix(d, rand.New(rand.NewPCG(seed, 1))) //nolint:gosec // reproducible on purpose
}

// steps returns the steps of the first span of a mix.
func steps(m *Mix, span time.Duration) []Step {
	var all []Step
	for at := time.Duration(0); ; {
		s := m.Next()
		if at += s.Pause; at >= span {
			return all
		}
		all = append(all, s)
	}
}

// questions puts steps on one time line.
func questions(all []Step) []asked {
	var qs []asked
	var at time.Duration
	for _, s := range all {
		at += s.Pause
		for _, q := range s.Questions {
			qs = append(qs, asked{q, at + q.After})
		}
	}
	slices.SortStableFunc(qs, func(a, b asked) int { return int(a.at - b.at) })
	return qs
}

// eachMix runs check on a day of every device of a world, one of each kind at least, and of the guest.
func eachMix(t *testing.T, check func(t *testing.T, w *World, d *Device, day []Step)) {
	t.Helper()
	for _, seed := range []int64{1, 42} {
		w := mustNew(t, seed, 20)
		for i, d := range append(w.All(), w.Guest) {
			check(t, w, d, steps(newMix(w, d, uint64(i)), day)) //nolint:gosec // an index
		}
	}
}

func TestMix_deterministic(t *testing.T) {
	w := mustNew(t, 1, 12)
	for _, d := range append(w.All(), w.Guest) {
		a := steps(newMix(w, d, 7), day)
		if b := steps(newMix(w, d, 7), day); !reflect.DeepEqual(a, b) {
			t.Errorf("%s: same seed, different mix", d.Name)
		}
		if c := steps(newMix(w, d, 8), day); reflect.DeepEqual(a, c) {
			t.Errorf("%s: different seeds, same mix", d.Name)
		}
	}
}

func TestMix_steps(t *testing.T) {
	eachMix(t, func(t *testing.T, _ *World, d *Device, all []Step) {
		views := 0
		for _, s := range all {
			n := len(s.Questions)
			if s.Pause < 0 || n == 0 || s.Questions[0].After != 0 {
				t.Fatalf("%s: malformed step %+v", d.Name, s)
			}
			if !slices.IsSortedFunc(s.Questions, func(a, b Question) int { return int(a.After - b.After) }) {
				t.Errorf("%s: questions out of order: %+v", d.Name, s)
			}
			if last := s.Questions[n-1].After; n > 45 || last > 2*time.Second {
				t.Errorf("%s: %d questions within %s", d.Name, n, last)
			}
			if s.Background {
				continue
			}
			views++
			names := map[string]bool{}
			for _, q := range s.Questions {
				names[q.Name] = true
			}
			if len(names) < 4 || len(names) > 15 {
				t.Errorf("%s: a page view of %d names", d.Name, len(names))
			}
		}
		if d.Quiet != (views == 0) {
			t.Errorf("%s (%s) has %d page views", d.Name, d.Kind, views)
		}
	})
}

func TestMix_questions(t *testing.T) {
	eachMix(t, func(t *testing.T, w *World, d *Device, all []Step) {
		domains := d.Domains()
		scenario := map[string]bool{}
		for _, name := range w.Scenarios.NXDomains {
			scenario[registrable(t, name)] = true
		}
		count := map[QuestionKind]int{}
		types := map[uint16]bool{}
		met := map[string]bool{}
		for _, q := range questions(all) {
			count[q.Kind]++
			types[q.Qtype] = true
			if q.Name != strings.ToLower(q.Name) || strings.HasSuffix(q.Name, ".") {
				t.Errorf("%q is not normalized", q.Name)
			}
			domain, ok := behaviour.Registrable(q.Name)
			if ok && behaviour.DataLabel(q.Name, domain) {
				t.Errorf("%q counts as data", q.Name)
			}
			switch q.Kind {
			case Everyday:
				met[domain] = true
				if !slices.Contains(domains, domain) {
					t.Errorf("%s asks for %s, which is not its own", d.Name, q.Name)
				}
			case Ad:
				if !slices.Contains(w.AdNames, q.Name) {
					t.Errorf("%s is no ad", q.Name)
				}
			case NX:
				if w.Exists(q.Name) || scenario[domain] {
					t.Errorf("%s exists or is a scenario's", q.Name)
				}
			case Local:
				if !slices.Contains(w.Local, q.Name) {
					t.Errorf("%s is no local name", q.Name)
				}
			case Reverse:
				if !slices.ContainsFunc(w.Devices, func(o *Device) bool {
					arpa, err := dns.ReverseAddr(o.V4.String())
					return err == nil && arpa == q.Name+"."
				}) {
					t.Errorf("%s is no device's address", q.Name)
				}
			case CheckIn:
				if q.Name != d.CheckIn {
					t.Errorf("%s checks in at %s", d.Name, q.Name)
				}
			}
		}
		if d.Quiet {
			if len(count) != 2 || count[CheckIn] == 0 || count[Everyday] == 0 {
				t.Errorf("%s (%s) asks %v", d.Name, d.Kind, count)
			}
			return
		}
		for _, kind := range []QuestionKind{Everyday, Ad, NX, Local, Reverse} {
			if count[kind] == 0 {
				t.Errorf("%s: no question of kind %d", d.Name, kind)
			}
		}
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypePTR, dns.TypeSRV, dns.TypeTXT, dns.TypeSVCB} {
			if !types[qtype] {
				t.Errorf("%s: no question for %s", d.Name, dns.TypeToString[qtype])
			}
		}
		if types[dns.TypeHTTPS] != d.Apple {
			t.Errorf("%s: Apple = %v, asks for HTTPS = %v", d.Name, d.Apple, types[dns.TypeHTTPS])
		}
		if share := float64(count[Ad]) / float64(count[Everyday]); share < 0.04 || share > 0.12 {
			t.Errorf("%s: %.3f of the questions are ads", d.Name, share)
		}
		if limit := behaviour.For(behaviour.High).QuietPerDay; len(met) <= limit {
			t.Errorf("%s meets %d domains a day, a quiet device up to %d", d.Name, len(met), limit)
		}
	})
}

// detected runs questions through the detectors as the product does with a device it knows nothing of yet. It returns
// the domains with a beacon, the largest number of missing domains within the window, and how often names carried data.
func detected(qs []asked, level behaviour.Level) (beacons map[string]bool, missing, data int) {
	th := behaviour.For(level)
	start := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	beacons = map[string]bool{}
	calls := map[string][]time.Time{}
	lookups := map[string]*behaviour.Window{}
	nx := behaviour.NewWindow(behaviour.NXBurstWindow)
	for _, q := range qs {
		at := start.Add(q.at)
		domain, ok := behaviour.Registrable(q.Name)
		if q.Kind == NX {
			// The product does not count single labels. They do here: the mix keeps the limit with them.
			if !ok {
				domain = q.Name
			}
			missing = max(missing, nx.Add(domain, at))
			continue
		}
		if !ok || behaviour.Under(q.Name, []string{LocalDomain}) {
			continue
		}
		if behaviour.DataLabel(q.Name, domain) {
			if lookups[domain] == nil {
				lookups[domain] = behaviour.NewWindow(behaviour.LookupDataWindow)
			}
			if behaviour.LookupData(lookups[domain].Add(q.Name, at), th) {
				data++
			}
		}
		times := calls[domain]
		if len(times) > 0 && at.Sub(times[len(times)-1]) <= th.BeaconMerge {
			continue
		}
		times = append(times, at)
		if len(times) > 256 { // what the product keeps
			times = times[1:]
		}
		calls[domain] = times
		if _, ok := behaviour.Beacon(times, th); ok {
			beacons[domain] = true
			delete(calls, domain)
		}
	}
	return beacons, missing, data
}

func TestMix_raisesNoSignal(t *testing.T) {
	w := mustNew(t, 42, 10) // one device of each kind: the detectors take long with the race detector on
	for i, d := range append(w.All(), w.Guest) {
		t.Run(d.Name, func(t *testing.T) {
			t.Parallel()
			qs := questions(steps(newMix(w, d, uint64(i)), day)) //nolint:gosec // an index
			want := map[string]bool{}
			if d.Quiet {
				want[registrable(t, d.CheckIn)] = true
			}
			for _, level := range []behaviour.Level{behaviour.Low, behaviour.Normal, behaviour.High} {
				beacons, missing, data := detected(qs, level)
				if !reflect.DeepEqual(beacons, want) {
					t.Errorf("%s, level %s: beacons %v, want %v", d.Kind, level, beacons, want)
				}
				if missing > 5 || behaviour.NXBurst(missing, behaviour.For(level)) {
					t.Errorf("%s, level %s: %d missing domains", d.Kind, level, missing)
				}
				if data > 0 {
					t.Errorf("%s, level %s: names carry data", d.Kind, level)
				}
			}
		})
	}
}

// The seeded history plays a mix of fewer names on its first days.
func TestMix_fewNames(t *testing.T) {
	w := mustNew(t, 1, 12)
	d := *w.Laptop()
	d.Names = d.Names[:2]
	for _, q := range questions(steps(newMix(w, &d, 1), day)) {
		if q.Kind == Everyday && !slices.Contains(d.Domains(), registrable(t, q.Name)) {
			t.Errorf("asks for %s, not under %v", q.Name, d.Domains())
		}
	}
}

func TestActivity(t *testing.T) {
	w := mustNew(t, 1, 12)
	monday := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	saturday := monday.AddDate(0, 0, 5)
	at := func(d *Device, day time.Time, hour int) float64 {
		return Activity(d, day.Add(time.Duration(hour)*time.Hour))
	}
	for _, d := range append(w.All(), w.Guest) {
		for hour := range 24 {
			for _, day := range []time.Time{monday, saturday} {
				a := at(d, day, hour)
				if a < 0 || a > 1 || d.Quiet && a != 1 {
					t.Errorf("%s (%s) on %s at %d: %v", d.Name, d.Kind, day.Weekday(), hour, a)
				}
				if !d.Quiet && hour < 6 && (a == 0 || a > BackgroundOnly) {
					t.Errorf("%s (%s) at %d in the night: %v", d.Name, d.Kind, hour, a)
				}
			}
			away := hour >= 8 && hour < 17 && (d.Kind == Phone || d == w.Laptop())
			if got := at(d, monday, hour) == 0; got != away {
				t.Errorf("%s (%s) on a workday at %d: away = %v", d.Name, d.Kind, hour, got)
			}
			if at(d, saturday, hour) == 0 {
				t.Errorf("%s (%s) is away on a Saturday at %d", d.Name, d.Kind, hour)
			}
		}
	}
	if tv := w.TV(); at(tv, monday, 20) != 1 || at(tv, monday, 14) > BackgroundOnly {
		t.Error("the TV is not mainly on in the evening")
	}
}

func TestReverse(t *testing.T) {
	if got := reverse(netip.MustParseAddr("192.168.1.20")); got != "20.1.168.192.in-addr.arpa" {
		t.Errorf("reverse = %q", got)
	}
}

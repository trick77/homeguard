package behaviour

import (
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/trick77/homeguard/internal/event"
	"github.com/trick77/homeguard/internal/store"
)

func TestUsual(t *testing.T) {
	repeat := func(n, hours int) []int { return slices.Repeat([]int{n}, hours) }
	for _, c := range []struct {
		name  string
		peaks []int
		days  []int
		want  int
	}{
		{"nothing known", nil, nil, 0},
		{"too few hours", repeat(5, usualHours-1), []int{5, 5, 5}, 0},
		{"enough hours", repeat(5, usualHours), []int{5}, 5},
		{"an earlier burst over two hours", append([]int{2855, 2854}, repeat(5, usualHours-2)...), []int{2855, 2854, 5}, 5},
		{"busy on two days", append([]int{60, 60}, repeat(5, 100)...), []int{60, 60, 5, 5}, 5},
		{"busy on three days", append([]int{60, 70, 80}, repeat(5, 100)...), []int{5, 80, 60, 70}, 60},
		{"busy every tenth hour", append(repeat(5, 90), repeat(50, 11)...), nil, 50},
	} {
		before := slices.Clone(c.peaks)
		if got := Usual(c.peaks, c.days); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
		if !slices.Equal(before, c.peaks) {
			t.Errorf("%s: the peaks were changed", c.name)
		}
	}
}

func TestBurstLimit(t *testing.T) {
	for _, c := range []struct {
		level       Level
		usual, want int
	}{
		{Low, 0, 1000}, {Normal, 0, 500}, {High, 0, 300},
		{Low, 5, 100}, {Normal, 5, 50}, {High, 5, 30},
		{Low, 54, 432}, {Normal, 54, 216}, {High, 54, 162}, {Normal, 1100, windowCap},
	} {
		if got := BurstLimit(c.usual, For(c.level)); got != c.want {
			t.Errorf("%s, usually %d: the limit is %d, want %d", c.level, c.usual, got, c.want)
		}
	}
}

// crawl asks for n domains, one a second, from start on.
func crawl(device byte, n int, start time.Time) []event.Event {
	events := make([]event.Event, n)
	for i := range events {
		events[i] = query(device, fmt.Sprintf("www.crawled%d.com", i), start.Add(time.Duration(i)*time.Second))
	}
	return events
}

// usually has a device ask for that many domains at most in each of the hours before now.
func (r *rig) usually(device, domains, hours int) {
	r.t.Helper()
	for i := range hours {
		r.exec(`INSERT INTO device_peak (device_id, hour, domains) VALUES (?, ?, ?)`,
			device, hourOf(time.Now().Add(-time.Duration(i+1)*time.Hour)), domains)
	}
}

// reason returns the sentence of the newest signal.
func (r *rig) reason() string {
	r.t.Helper()
	var kind, subject, detail string
	r.must(r.db.QueryRowContext(r.t.Context(), `SELECT kind, subject, detail FROM signal ORDER BY id DESC LIMIT 1`).
		Scan(&kind, &subject, &detail))
	return Reason(kind, subject, detail)
}

func (r *rig) flushed() {
	r.t.Helper()
	time.Sleep(flushEvery)
	synctest.Wait()
}

const crawled = "domain_burst  open 1"

// Device 3 is learning: nothing else is raised there.
func TestDomainBurst_againstWhatIsUsual(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.usually(3, 5, usualHours)
		r.start()
		now := time.Now()
		events := crawl(3, 120, now)
		r.record(events[:49]...)
		r.wantSignals(3)
		r.record(events[49:]...)
		r.wantSignals(3, crawled)
		r.flushed() // tells what it grew to, without counting it again
		r.wantSignals(3, crawled)
		if got, want := r.reason(), "Asked for 120 different domains within 10 minutes, such as crawled119.com, "+
			"crawled118.com, crawled117.com. Even when busy, it usually asks for no more than about 5."; got != want {
			t.Errorf("reason = %q, want %q", got, want)
		}
		r.want(now.Add(119*time.Second).UnixMilli(), `SELECT last_seen FROM signal`)
		r.want(50, `SELECT domains FROM device_peak WHERE hour = ?`, hourOf(now)) // not all of it, or it would be usual soon
		r.want(0, `SELECT count(*) FROM normal`)
	})
}

func TestDomainBurst_unknownDevice(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		r.usually(3, 5, usualHours-1)
		r.start()
		events := crawl(3, 500, time.Now())
		r.record(events[:499]...)
		r.wantSignals(3)
		r.record(events[499])
		r.wantSignals(3, crawled)
		if got, want := r.reason(), "Asked for 500 different domains within 10 minutes, such as crawled499.com, "+
			"crawled498.com, crawled497.com."; got != want {
			t.Errorf("reason = %q, want %q", got, want)
		}
	})
}

// Spread over time it is no burst, nor is what a list blocked.
func TestDomainBurst_notForOtherQueries(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.usually(3, 5, usualHours)
		r.start()
		slow, blocked := crawl(3, 100, time.Now()), crawl(3, 100, time.Now().Add(time.Hour))
		for i := range slow {
			slow[i].Time = time.Now().Add(time.Duration(i) * 20 * time.Second)
			blocked[i].Result = event.Blocked
		}
		r.record(slow...)
		r.record(blocked...)
		r.wantSignals(3)
		r.flushed()
		r.want(31, `SELECT max(domains) FROM device_peak`)
	})
}

func TestDomainBurst_repeats(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.usually(3, 5, usualHours)
		r.start()
		now := time.Now()
		r.record(crawl(3, 60, now)...)
		r.record(crawl(3, 60, now.Add(30*time.Minute))...)
		r.wantSignals(3, crawled)
		// An earlier burst does not hide the next one.
		r.record(crawl(3, 60, now.Add(2*time.Hour))...)
		r.wantSignals(3, "domain_burst  open 2")
	})
}

// The window stays full for a while: what the owner dismissed must not be back with the next query.
func TestDomainBurst_dismissed(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.usually(3, 5, usualHours)
		r.start()
		now := time.Now()
		events := crawl(3, 70, now)
		r.record(events[:60]...)
		r.must(r.e.Dismiss(r.t.Context(), r.signalID(store.SignalDomainBurst)))
		r.record(events[60:]...)
		r.flushed()
		r.wantSignals(3, "domain_burst  dismissed 1")
		r.want(0, `SELECT count(*) FROM signal WHERE detail LIKE '%"count":70%'`)
		r.record(crawl(3, 60, now.Add(2*time.Hour))...)
		r.wantSignals(3, "domain_burst  dismissed 1", crawled)
		r.must(r.e.MarkNormal(r.t.Context(), r.signalID(store.SignalDomainBurst)))
		r.record(crawl(3, 60, now.Add(4*time.Hour))...)
		r.wantSignals(3, "domain_burst  dismissed 1", "domain_burst  normal 1")
	})
}

// Over, and then another one within the hour: that is not what the owner dismissed.
func TestDomainBurst_anotherAfterADismissal(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.usually(3, 5, usualHours)
		r.start()
		now := time.Now()
		r.record(crawl(3, 60, now)...)
		r.must(r.e.Dismiss(r.t.Context(), r.signalID(store.SignalDomainBurst)))
		r.record(crawl(3, 60, now.Add(30*time.Minute))...)
		r.wantSignals(3, "domain_burst  dismissed 1", crawled)
	})
}

// On for an hour a day: its hours are spread over weeks.
func TestDomainBurst_rarelyUsedDevice(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		for i := range usualHours {
			r.exec(`INSERT INTO device_peak (device_id, hour, domains) VALUES (3, ?, 5)`,
				hourOf(time.Now().Add(-time.Duration(i+1)*day)))
		}
		r.start()
		r.record(crawl(3, 60, time.Now())...)
		r.wantSignals(3, crawled)
	})
}

// Always on, but in use for two hours in the evening: that is under a tenth of its hours.
func TestDomainBurst_busyEveryEvening(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.usually(3, 5, 4*24)
		r.exec(`UPDATE device_peak SET domains = 60 WHERE hour / 3600000 % 24 IN (19, 20)`)
		r.start()
		r.record(crawl(3, 70, time.Now())...)
		r.wantSignals(3)
	})
}

// Names that do not exist are an nx_burst: not two kinds of signals, which would be an incident.
func TestDomainBurst_notForNamesThatDoNotExist(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.usually(1, 5, usualHours)
		r.start()
		events := crawl(1, 55, time.Now())
		for i := range events {
			events[i].Rcode = dns.RcodeNameError
		}
		r.record(events...)
		r.wantSignals(1, "nx_burst  open 1")
	})
}

func TestDomainBurst_afterARestart(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.start()
		for i := range usualHours {
			r.record(crawl(3, 5, time.Now().Add(time.Duration(i-usualHours)*time.Hour))...)
		}
		r.stop()
		r.want(usualHours, `SELECT count(*) FROM device_peak WHERE device_id = 3 AND domains = 5`)
		r.start()
		r.record(crawl(3, 50, time.Now())...)
		r.wantSignals(3, crawled)
	})
}

// It joins an incident like any other, and no registry is asked about it: it has no domain.
func TestDomainBurst_escalates(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		now := time.Now()
		r.usually(1, 5, usualHours)
		for i := range 60 {
			r.knows(1, now.Add(-20*day), fmt.Sprintf("crawled%d.com", i))
		}
		r.start()
		r.record(crawl(1, 60, now)...)
		r.wantSignals(1, crawled)
		time.Sleep(2 * requeueEvery)
		synctest.Wait()
		if got := r.names.all(); len(got) != 0 {
			t.Errorf("asked the registry for %q", got)
		}
		r.record(burst(1, now.Add(time.Minute))...)
		r.wantSignals(1, "domain_burst  escalated 1", "nx_burst  escalated 1")
	})
}

func TestDomainBurst_mergedKeepsWhatWasNotWritten(t *testing.T) {
	inBubble(t, func(_ *testing.T, r *rig) {
		r.start()
		now := time.Now()
		r.record(crawl(3, 7, now)...)
		r.record(crawl(2, 4, now)...)
		r.exec(`DELETE FROM device WHERE id = 3`)
		r.e.Merged(3, 2)
		r.want(7, `SELECT domains FROM device_peak WHERE device_id = 2`)
	})
}

func TestDomainBurst_prune(t *testing.T) {
	inBubble(t, func(t *testing.T, r *rig) {
		now := time.Now()
		kept := hourOf(now.Add(-keepFor))
		r.exec(`INSERT INTO device_peak (device_id, hour, domains) VALUES (3, ?, 1), (3, ?, 1)`,
			kept, kept-time.Hour.Milliseconds())
		r.start() // prunes at once
		r.want(kept, `SELECT min(hour) FROM device_peak`)
		r.record(query(3, "a.com", now))
		r.flushed()
		r.e.sweep(now.Add(2 * time.Hour))
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		if p := r.e.devices[3]; len(p.peaks) != 1 || p.recent != nil {
			t.Errorf("%d hours and the window %v are still held", len(p.peaks), p.recent)
		}
	})
}

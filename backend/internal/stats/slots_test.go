package stats

import (
	"database/sql"
	"testing"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

// slotStart is the start of the i-th slot after t0.
func slotStart(i int) time.Time { return t0.Add(time.Duration(i) * store.Slot) }

func insertSlot(t *testing.T, db *sql.DB, slot int, kind, key string, n int64) {
	t.Helper()
	exec(t, db, `INSERT INTO stat_slot (slot, kind, key, count) VALUES (?, ?, ?, ?)`, slotStart(slot).UnixMilli(), kind, key, n)
}

func insertQueries(t *testing.T, db *sql.DB, hour int, result string, cached bool, n int64) {
	t.Helper()
	exec(t, db, `INSERT INTO query_hour (hour, result, cached, count) VALUES (?, ?, ?, ?)`,
		slotStart(hour*slotsPerHour).UnixMilli(), result, cached, n)
}

func readSlots(t *testing.T, db *sql.DB, since, until time.Time) []Slot {
	t.Helper()
	slots, err := ReadSlots(t.Context(), db, since, until)
	if err != nil {
		t.Fatal(err)
	}
	return slots
}

// each returns a figure of every slot.
func each(slots []Slot, figure func(Slot) int64) []int64 {
	out := make([]int64, len(slots))
	for i, s := range slots {
		out[i] = figure(s)
	}
	return out
}

func allowed(s Slot) int64 { return s.Allowed }

func TestReadSlots_empty(t *testing.T) {
	db := openDB(t)
	equal(t, "slots", readSlots(t, db, t0.Add(59*time.Minute), t0.Add(29*time.Minute)), []Slot{
		{Start: t0}, {Start: slotStart(1)},
	})
	equal(t, "no slots", readSlots(t, db, t0, t0.Add(9*time.Minute)), []Slot(nil))
}

func TestReadSlots_fine(t *testing.T) {
	db := openDB(t)
	insertSlot(t, db, -1, store.SlotAllowed, "", 100) // outside the range, and the fine counters began before it
	insertSlot(t, db, 7, store.SlotAllowed, "", 100)
	insertSlot(t, db, 1, store.SlotAllowed, "", 9)
	insertSlot(t, db, 1, store.SlotAllowedCached, "", 4)
	insertSlot(t, db, 1, store.SlotAdBlocked, "", 3)
	insertSlot(t, db, 1, store.SlotThreatBlocked, "", 2)
	insertSlot(t, db, 1, store.SlotTimeCache, "1", 3)
	insertSlot(t, db, 1, store.SlotTimeCache, "2", 1)
	insertSlot(t, db, 1, store.SlotTimeUpstream, "20", 1)
	insertSlot(t, db, 1, store.SlotTimeUpstream, "100", 2)
	insertSlot(t, db, 1, store.SlotTimeUpstream, "broken", 50)
	insertSlot(t, db, 6, store.SlotLimited, "", 5)
	insertQueries(t, db, 0, store.ResultAllowed, false, 1000) // the hours no longer count

	want := make([]Slot, 7)
	for i := range want {
		want[i].Start = slotStart(i)
	}
	want[1] = Slot{
		Start: slotStart(1), Allowed: 9, Cached: 4, AdBlocked: 3, ThreatBlocked: 2, FromCache: 4, FromUpstream: 3,
		UpstreamClasses: map[int64]int64{20: 1, 100: 2}, UpstreamClass: 100,
	}
	want[6].Limited = 5
	equal(t, "slots", readSlots(t, db, t0, slotStart(7)), want)
}

func TestReadSlots_onlyHours(t *testing.T) {
	for name, fine := range map[string]bool{"no fine counters": false, "fine ones later": true} {
		t.Run(name, func(t *testing.T) {
			db := openDB(t)
			if fine {
				insertSlot(t, db, 12, store.SlotAllowed, "", 1)
			}
			insertQueries(t, db, -1, store.ResultAllowed, false, 1000) // outside the range
			insertQueries(t, db, 0, store.ResultAllowed, false, 10)
			insertQueries(t, db, 0, store.ResultAllowed, true, 10)
			insertQueries(t, db, 0, store.ResultAdBlocked, false, 6)
			insertQueries(t, db, 0, store.ResultAdBlocked, true, 6)
			insertQueries(t, db, 0, store.ResultThreatBlocked, false, 1)
			insert(t, db, 0, store.StatTimeCache, "1", 6)
			insert(t, db, 0, store.StatTimeUpstream, "20", 12)
			insert(t, db, 0, store.StatTimeUpstream, "100", 6)
			insert(t, db, 0, store.StatLimited, "192.0.2.1", 5)
			insert(t, db, 0, store.StatLimited, "", 1)
			insert(t, db, 0, store.StatName, "a.example", 1000)

			want := make([]Slot, 12)
			for i := range want {
				want[i].Start = slotStart(i)
				if i < 6 {
					want[i] = Slot{
						Start: slotStart(i), Allowed: 3, Cached: 1, AdBlocked: 2, FromCache: 1, FromUpstream: 3,
						UpstreamClasses: map[int64]int64{20: 2, 100: 1}, UpstreamClass: 20, Limited: 1, Spread: true,
					}
				}
			}
			// The rest of a division goes to the earliest.
			want[0].Allowed, want[1].Allowed = 4, 4
			want[0].Cached, want[1].Cached, want[2].Cached, want[3].Cached = 2, 2, 2, 2
			want[0].ThreatBlocked = 1
			equal(t, "slots", readSlots(t, db, t0, slotStart(12)), want)
		})
	}
}

// Nothing of the running hour is spread over slots still to come.
func TestReadSlots_onlyHoursInTheRunningOne(t *testing.T) {
	db := openDB(t)
	insertQueries(t, db, 1, store.ResultAllowed, false, 7)
	equal(t, "allowed", each(readSlots(t, db, t0, slotStart(9)), allowed), []int64{0, 0, 0, 0, 0, 0, 3, 2, 2})
}

func TestReadSlots_fineFromTheMiddle(t *testing.T) {
	db := openDB(t)
	insertQueries(t, db, 0, store.ResultAllowed, false, 6)
	insertQueries(t, db, 1, store.ResultAllowed, false, 20)
	insertQueries(t, db, 1, store.ResultAdBlocked, false, 1) // fewer than the slots have: never below 0
	insertQueries(t, db, 2, store.ResultAllowed, false, 1000)
	insert(t, db, 1, store.StatTimeUpstream, "20", 5)
	insertSlot(t, db, 8, store.SlotAllowed, "", 2) // counting began in the middle of it
	insertSlot(t, db, 8, store.SlotTimeUpstream, "20", 1)
	insertSlot(t, db, 8, store.SlotAdBlocked, "", 3)
	insertSlot(t, db, 10, store.SlotAllowed, "", 8)
	insertSlot(t, db, 12, store.SlotAllowed, "", 5)

	slots := readSlots(t, db, t0, slotStart(18))
	equal(t, "allowed", each(slots, allowed),
		[]int64{1, 1, 1, 1, 1, 1 /**/, 4, 3, 3 + 2, 0, 8, 0 /**/, 5, 0, 0, 0, 0, 0})
	equal(t, "from upstream", each(slots[6:12], func(s Slot) int64 { return s.FromUpstream }), []int64{2, 1, 1 + 1, 0, 0, 0})
	equal(t, "classes", slots[8].UpstreamClasses, map[int64]int64{20: 2})
	equal(t, "blocked", each(slots[6:12], func(s Slot) int64 { return s.AdBlocked }), []int64{0, 0, 3, 0, 0, 0})
	for i, s := range slots {
		// Slot 8 has both, the later ones are counted only.
		if s.Spread != (i <= 8) {
			t.Errorf("slot %d: spread = %v", i, s.Spread)
		}
	}
}

// A slot the hour's few did not reach holds no guess.
func TestReadSlots_spreadOnlyWhereSomethingWent(t *testing.T) {
	db := openDB(t)
	insertQueries(t, db, 0, store.ResultThreatBlocked, false, 1)
	want := []Slot{{Start: t0, ThreatBlocked: 1, Spread: true}, {Start: slotStart(1)}}
	equal(t, "slots", readSlots(t, db, t0, slotStart(6))[:2], want)
}

func TestReadSlots_fineFromTheFirstSlot(t *testing.T) {
	db := openDB(t)
	insertQueries(t, db, 0, store.ResultAllowed, false, 12)
	insertQueries(t, db, 1, store.ResultAllowed, false, 20)
	insertSlot(t, db, 6, store.SlotAllowed, "", 2)
	insertSlot(t, db, 7, store.SlotAllowed, "", 8)
	equal(t, "allowed", each(readSlots(t, db, t0, slotStart(12)), allowed),
		[]int64{2, 2, 2, 2, 2, 2 /**/, 2 + 10, 8, 0, 0, 0, 0})
}

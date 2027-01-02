package httpapi

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/trick77/homeguard/internal/device"
	"github.com/trick77/homeguard/internal/filter"
	"github.com/trick77/homeguard/internal/identify"
	"github.com/trick77/homeguard/internal/oui"
	"github.com/trick77/homeguard/internal/store"
)

// States of a device's profile.
const (
	stateLearning = "learning"
	stateWatching = "watching"
)

// Why a device cannot be frozen.
const (
	freezeLearning = "learning"
	freezeMAC      = "mac"
)

const (
	// deviceAge is how long a silent device stays listed that has neither configuration nor anything open.
	deviceAge  = 7 * 24 * time.Hour
	maxDevices = 500
	// maxAddresses of one device: privacy extensions give it a new one every day.
	maxAddresses = 50
	maxMuteHours = 720
)

// deviceIP is the address device d is shown with.
const deviceIP = store.DeviceAddr

// sameAsLabel is the label of the device o that device d may well be.
const sameAsLabel = `(SELECT ` + store.DeviceLabel + ` FROM device d WHERE d.id = o.id)`

type devicesBody struct {
	Devices []deviceBody `json:"devices"`
}

func (a api) devices(w http.ResponseWriter, r *http.Request) error {
	now := a.Now()
	visible, err := a.Devices.Visible(r.Context())
	if err != nil {
		return err
	}
	ds, err := selectAll(r.Context(), a.DB, func(rows *sql.Rows) (deviceBody, error) {
		var (
			d               deviceBody
			addresses, macs string
			latest          string
			why             string
			first, last     int64
			muted           sql.NullInt64
			learned         sql.NullInt64
			sameID, sameAt  sql.NullInt64
			sameName        sql.NullString
			frozen, banned  sql.NullInt64
			guess           identify.Guess
		)
		if err := rows.Scan(&d.ID, &d.Name, &d.MAC, &d.Kind, &first, &last, &d.Queries, &d.Blocked, &muted,
			&learned, &d.Learning.ActiveDays, &d.OpenIncidents, &d.OpenSignals, &addresses, &d.Policy,
			&d.NameOwner, &d.AutoName, &macs, &sameID, &sameName, &sameAt, &frozen,
			&d.FrozenDomains, &banned, &why, &d.Label, &latest,
			&guess.Label, &guess.Kind, &guess.Source); err != nil {
			return d, err
		}
		d.Guess = newGuess(guess)
		d.FirstSeen, d.LastSeen = fromMillis(first), fromMillis(last)
		d.Vendor, _ = oui.Vendor(d.MAC)
		d.RandomMAC = oui.Random(d.MAC)
		d.Learning.State, d.Learning.LearnedAt = stateLearning, nullTime(learned)
		if learned.Valid {
			d.Learning.State = stateWatching
		}
		d.FrozenAt, d.BannedAt, d.MACVisible = nullTime(frozen), nullTime(banned), visible[d.ID]
		switch {
		case !learned.Valid && !frozen.Valid:
			d.Freeze = freezeLearning
		case !visible[d.ID]:
			d.Freeze = freezeMAC
		}
		if muted.Int64 > now.UnixMilli() {
			d.MutedUntil = nullTime(muted)
		}
		if sameID.Valid {
			d.SameAs = &sameAsBody{ID: sameID.Int64, Name: sameName.String, LastSeen: fromMillis(sameAt.Int64), Why: why}
		}
		err := json.Unmarshal([]byte(addresses), &d.Addresses)
		if err != nil {
			return d, err
		}
		if visible[d.ID] {
			// The latest ones: in the order they are shown in, old IPv4 addresses would push out the IPv6 ones it is about.
			var ips []string
			if err := json.Unmarshal([]byte(latest), &ips); err != nil {
				return d, err
			}
			d.Unenforced = a.Devices.OnlyTold(ips, now)
		}
		d.MACs, err = parseMACs(macs)
		return d, err
	}, `SELECT d.id, d.name, coalesce(d.mac, ''), d.kind, d.first_seen, d.last_seen, d.queries, d.blocked,
			d.muted_until, d.learned_at, d.active_days,
			(SELECT count(*) FROM incident i WHERE i.device_id = d.id AND i.state = ?1) AS open_incidents,
			(SELECT count(*) FROM signal s WHERE s.device_id = d.id AND s.state = ?5 AND `+signalCounts+`) AS open_signals,
			(SELECT json_group_array(ip) FROM
				(SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY `+store.AddrOrder+` LIMIT ?2)),
			coalesce(d.policy_id, ?6), d.name_owner, d.auto_name,
			(SELECT json_group_array(json_object('mac', mac, 'first', first_seen, 'last', last_seen, 'joined', joined)) FROM
				(SELECT * FROM device_mac WHERE device_id = d.id ORDER BY last_seen DESC, mac = d.mac DESC, mac)),
			o.id, `+sameAsLabel+`, o.last_seen,
			d.frozen_at, (SELECT count(*) FROM frozen_domain f WHERE f.device_id = d.id),
			d.banned_at, d.same_as_why, `+store.DeviceLabel+`,
			(SELECT json_group_array(ip) FROM
				(SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY last_seen DESC, ip LIMIT ?2)),
			coalesce(g.label, ''), coalesce(g.kind, ''), coalesce(g.source, '')
		FROM device d LEFT JOIN device o ON o.id = d.same_as LEFT JOIN device_guess g ON g.device_id = d.id
		WHERE d.last_seen >= ?3 OR d.policy_id IS NOT NULL OR d.name_owner = 1 OR d.muted_until > ?7
			OR d.frozen_at IS NOT NULL OR d.banned_at IS NOT NULL OR open_incidents > 0 OR open_signals > 0
		ORDER BY d.last_seen DESC, d.id DESC LIMIT ?4`,
		store.IncidentOpen, maxAddresses, now.Add(-deviceAge).UnixMilli(), maxDevices, store.SignalOpen,
		filter.DefaultPolicy, now.UnixMilli())
	if err != nil {
		return fmt.Errorf("read devices: %w", err)
	}
	return ok(w, devicesBody{Devices: ds})
}

// parseMACs reads the MACs as the query returns them, with the times as stored.
func parseMACs(s string) ([]deviceMAC, error) {
	var stored []struct {
		MAC, Joined string
		First, Last int64
	}
	if err := json.Unmarshal([]byte(s), &stored); err != nil {
		return nil, err
	}
	macs := make([]deviceMAC, 0, len(stored)) // never null
	for _, m := range stored {
		macs = append(macs, deviceMAC{
			MAC: m.MAC, FirstSeen: fromMillis(m.First), LastSeen: fromMillis(m.Last), Joined: m.Joined,
		})
	}
	return macs, nil
}

type mergeTargetsBody struct {
	Devices []mergeTarget `json:"devices"`
}

// mergeTargets returns the devices one can be merged into. All of them, unlike devices: a phone that comes back under a
// new MAC belongs to one not seen for long, or restored and not seen yet.
func (a api) mergeTargets(w http.ResponseWriter, r *http.Request) error {
	ds, err := selectAll(r.Context(), a.DB, func(rows *sql.Rows) (mergeTarget, error) {
		var (
			d    mergeTarget
			last int64
		)
		err := rows.Scan(&d.ID, &d.Name, &d.Address, &last, &d.Frozen, &d.Banned)
		d.LastSeen = fromMillis(last)
		return d, err
	}, `SELECT d.id, `+store.DeviceLabel+`, `+deviceIP+`, d.last_seen, d.frozen_at IS NOT NULL,
			d.banned_at IS NOT NULL FROM device d
		ORDER BY d.last_seen DESC, d.id DESC LIMIT ?`, maxDevices)
	if err != nil {
		return fmt.Errorf("read merge targets: %w", err)
	}
	return ok(w, mergeTargetsBody{Devices: ds})
}

type muteBody struct {
	Hours *int `json:"hours"` // a missing one must not unmute
}

func (a api) muteDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	b, err := decode[muteBody](w, r)
	if err != nil {
		return err
	}
	if b.Hours == nil || *b.Hours < 0 || *b.Hours > maxMuteHours {
		return badRequest(fmt.Sprintf("hours must be between 0 and %d", maxMuteHours))
	}
	return done(w, a.Incidents.Mute(r.Context(), id, time.Duration(*b.Hours)*time.Hour))
}

type deviceNameBody struct {
	Name *string `json:"name"` // "" gives it back to the reverse lookup, a missing one must not
}

func (a api) renameDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	b, err := decode[deviceNameBody](w, r)
	if err != nil {
		return err
	}
	if b.Name == nil {
		return badRequest("name is missing")
	}
	return done(w, a.Devices.Rename(r.Context(), id, *b.Name))
}

type mergeBody struct {
	Into int64 `json:"into"` // the device that stays
}

func (a api) mergeDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	b, err := decode[mergeBody](w, r)
	if err != nil {
		return err
	}
	if b.Into < 1 {
		return badRequest("into is missing")
	}
	return done(w, a.Devices.Merge(r.Context(), id, b.Into, device.JoinedOwner))
}

func (a api) declineSameAs(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Devices.NotSame(r.Context(), id))
}

func (a api) freezeDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Devices.Freeze(r.Context(), id))
}

func (a api) unfreezeDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Devices.Unfreeze(r.Context(), id))
}

func (a api) banDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Devices.Ban(r.Context(), id))
}

func (a api) unbanDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Devices.Unban(r.Context(), id))
}

type frozenBody struct {
	Domains []frozenDomain `json:"domains"`
}

func (a api) frozenDomains(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ds, err := a.Devices.FrozenDomains(r.Context(), id)
	if err != nil {
		return err
	}
	body := frozenBody{Domains: make([]frozenDomain, 0, len(ds))} // never null
	for _, d := range ds {
		body.Domains = append(body.Domains, frozenDomain{Domain: d.Domain, Source: d.Source, AddedAt: d.AddedAt.UTC()})
	}
	return ok(w, body)
}

func (a api) allowFrozen(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Devices.AllowFrozen(r.Context(), id, r.PathValue("domain")))
}

func (a api) removeFrozen(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Devices.RemoveFrozen(r.Context(), id, r.PathValue("domain")))
}

func (a api) removeDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	return done(w, a.Devices.Remove(r.Context(), id))
}

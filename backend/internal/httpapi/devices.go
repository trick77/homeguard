package httpapi

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/trick77/homeguard/internal/store"
)

const (
	deviceAge  = 7 * 24 * time.Hour // as long as the query log keeps its rows
	maxDevices = 500
	// maxAddresses of one device: privacy extensions give it a new one every day.
	maxAddresses = 50
	maxMuteHours = 720
)

// deviceIP is the address device d was last seen under.
const deviceIP = `coalesce((SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY last_seen DESC, ip LIMIT 1), '')`

type deviceBody struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	MAC           string     `json:"mac"` // "" for unknown
	Addresses     []string   `json:"addresses"`
	FirstSeen     time.Time  `json:"firstSeen"`
	LastSeen      time.Time  `json:"lastSeen"`
	Queries       int64      `json:"queries"`
	Blocked       int64      `json:"blocked"`
	OpenIncidents int        `json:"openIncidents"`
	MutedUntil    *time.Time `json:"mutedUntil"` // null unless in the future
}

type devicesBody struct {
	Devices []deviceBody `json:"devices"`
}

func (a api) devices(w http.ResponseWriter, r *http.Request) error {
	now := a.Now()
	ds, err := selectAll(r.Context(), a.DB, func(rows *sql.Rows) (deviceBody, error) {
		var (
			d           deviceBody
			addresses   string
			first, last int64
			muted       sql.NullInt64
		)
		if err := rows.Scan(&d.ID, &d.Name, &d.MAC, &first, &last, &d.Queries, &d.Blocked, &muted,
			&d.OpenIncidents, &addresses); err != nil {
			return d, err
		}
		d.FirstSeen, d.LastSeen = fromMillis(first), fromMillis(last)
		if muted.Int64 > now.UnixMilli() {
			d.MutedUntil = nullTime(muted)
		}
		err := json.Unmarshal([]byte(addresses), &d.Addresses)
		return d, err
	}, `SELECT d.id, d.name, coalesce(d.mac, ''), d.first_seen, d.last_seen, d.queries, d.blocked, d.muted_until,
			(SELECT count(*) FROM incident i WHERE i.device_id = d.id AND i.state = ?1) AS open_incidents,
			(SELECT json_group_array(ip) FROM
				(SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY last_seen DESC, ip LIMIT ?2))
		FROM device d WHERE d.last_seen >= ?3 OR open_incidents > 0
		ORDER BY d.last_seen DESC, d.id DESC LIMIT ?4`,
		store.IncidentOpen, maxAddresses, now.Add(-deviceAge).UnixMilli(), maxDevices)
	if err != nil {
		return fmt.Errorf("read devices: %w", err)
	}
	return ok(w, devicesBody{Devices: ds})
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

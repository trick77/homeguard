package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"github.com/trick77/homeguard/internal/identify"
	"github.com/trick77/homeguard/internal/oui"
)

const (
	// identifyAge is how recent an address must be to be asked: an older one may be another device's by now.
	identifyAge     = 7 * 24 * time.Hour
	identifyDomains = 8 // shown, those asked for most
)

// identifyBody is what a click on Identify found. Nothing of it is stored.
type identifyBody struct {
	Asked    []string       `json:"asked"`    // the addresses, none: it is in no network homeguard is in
	Answered bool           `json:"answered"` // to anything
	Claims   []claimBody    `json:"claims"`   // what it says it is
	Services []string       `json:"services"` // Bonjour's
	Ports    []openPortBody `json:"ports"`
	MAC      string         `json:"mac"`    // what it says, "" for unknown
	Vendor   string         `json:"vendor"` // of mac, "" for unknown
	Hints    []hintBody     `json:"hints"`  // from the query log
	Domains  []string       `json:"domains"`
}

type claimBody struct {
	Source string `json:"source"` // bonjour, upnp, netbios or web
	Name   string `json:"name"`
	Maker  string `json:"maker"`
	Model  string `json:"model"`
}

type openPortBody struct {
	Port    uint16 `json:"port"`
	Service string `json:"service"` // usually behind it
}

type hintBody struct {
	Name string `json:"name"` // it asked for
	Hint string `json:"hint"`
}

func (a api) identifyDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var one int
	if err := a.DB.QueryRowContext(r.Context(), `SELECT 1 FROM device WHERE id = ?`, id).Scan(&one); err != nil {
		return err // no such device
	}
	// What is known here first: it costs nothing and holds for a device that is asleep, too.
	b := identifyBody{Asked: []string{}, Claims: []claimBody{}, Services: []string{}, Ports: []openPortBody{}}
	if b.Hints, err = a.hints(r.Context(), id); err != nil {
		return fmt.Errorf("read a device's hints: %w", err)
	}
	if b.Domains, err = selectAll(r.Context(), a.DB, scanString,
		`SELECT domain FROM device_domain WHERE device_id = ? ORDER BY queries DESC, domain LIMIT ?`,
		id, identifyDomains); err != nil {
		return fmt.Errorf("read a device's domains: %w", err)
	}
	stored, err := selectAll(r.Context(), a.DB, scanString,
		`SELECT ip FROM device_addr WHERE device_id = ? AND last_seen >= ? ORDER BY last_seen DESC, ip LIMIT ?`,
		id, a.Now().Add(-identifyAge).UnixMilli(), maxAddresses)
	if err != nil {
		return fmt.Errorf("read a device's addresses: %w", err)
	}
	var ips []netip.Addr
	for _, s := range stored {
		if ip, err := netip.ParseAddr(s); err == nil {
			ips = append(ips, ip)
		}
	}

	if ips, err = a.Devices.StillAt(r.Context(), id, ips); err != nil {
		return err
	}
	found, err := a.Identify(r.Context(), id, ips)
	if err != nil {
		return err
	}
	for _, ip := range found.Asked {
		b.Asked = append(b.Asked, ip.String())
	}
	for _, c := range found.Claims {
		b.Claims = append(b.Claims, claimBody(c))
	}
	for _, p := range found.Ports {
		b.Ports = append(b.Ports, openPortBody(p))
	}
	b.Services = append(b.Services, found.Services...)
	b.Answered, b.MAC = found.Answered, found.MAC
	b.Vendor, _ = oui.Vendor(found.MAC)
	return ok(w, b)
}

// hints are the telling names among those the device asked for, as far back as the query log goes.
func (a api) hints(ctx context.Context, id int64) ([]hintBody, error) {
	hints := identify.Hints()
	names := make([]string, 0, len(hints))
	for _, h := range hints {
		names = append(names, h.Name)
	}
	list, err := json.Marshal(names)
	if err != nil {
		return nil, err
	}
	asked, err := selectAll(ctx, a.DB, scanString,
		`SELECT DISTINCT name FROM query WHERE device_id = ? AND name IN (SELECT value FROM json_each(?))`, id, string(list))
	if err != nil {
		return nil, err
	}
	out := []hintBody{}
	for _, h := range hints { // in their order
		for _, name := range asked {
			if name == h.Name {
				out = append(out, hintBody(h))
			}
		}
	}
	return out, nil
}

func scanString(rows *sql.Rows) (s string, err error) { return s, rows.Scan(&s) }

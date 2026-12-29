package device

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/ncruces/go-sqlite3"

	"github.com/trick77/homeguard/internal/filter"
)

var (
	// ErrNotFound is a device that does not exist.
	ErrNotFound = errors.New("device not found")
	// ErrUnknownPolicy is a policy that does not exist.
	ErrUnknownPolicy = errors.New("unknown profile")
)

// assigned says which policy a MAC or an address has, and through which device.
type assigned struct{ device, policy int64 }

// policies answers Devices.Policy from memory. It holds only the devices that are not in the default policy. The lock
// is its own: Devices.mu is held over database work, which a DNS query must not wait for.
type policies struct {
	mu    sync.RWMutex
	byMAC map[string]assigned
	byIP  map[netip.Addr]assigned
}

func newPolicies() *policies {
	return &policies{byMAC: map[string]assigned{}, byIP: map[netip.Addr]assigned{}}
}

// set notes the policy of a device under macs, where "" is none, and ips. Whatever device had them before has lost them.
func (p *policies) set(device, policy int64, macs []string, ips ...netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if policy == filter.DefaultPolicy {
		for _, mac := range macs {
			delete(p.byMAC, mac)
		}
		for _, ip := range ips {
			delete(p.byIP, ip)
		}
		return
	}
	a := assigned{device: device, policy: policy}
	for _, mac := range macs {
		if mac != "" {
			p.byMAC[mac] = a
		}
	}
	for _, ip := range ips {
		p.byIP[ip] = a
	}
}

// drop removes what gone says is no longer so.
func (p *policies) drop(gone func(assigned) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, a := range p.byMAC {
		if gone(a) {
			delete(p.byMAC, k)
		}
	}
	for k, a := range p.byIP {
		if gone(a) {
			delete(p.byIP, k)
		}
	}
}

// Policy returns the policy of whoever asks from ip, from memory only: it is called on every DNS query. Where the
// neighbour table knows the MAC, that alone decides, as in Resolve: after a DHCP change the address may still belong to
// its predecessor.
func (d *Devices) Policy(ip netip.Addr) int64 {
	ip = ip.Unmap().WithZone("")
	mac, known := "", false
	if d.opt.MAC != nil {
		mac, known = d.opt.MAC(ip)
	}
	d.policies.mu.RLock()
	defer d.policies.mu.RUnlock()
	var a assigned
	if known {
		a = d.policies.byMAC[mac]
	} else {
		a = d.policies.byIP[ip]
	}
	if a.policy == 0 { // not in there
		return filter.DefaultPolicy
	}
	return a.policy
}

// Load reads the devices' policies and which are frozen from the database, before the first query.
func (d *Devices) Load(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	// One row per MAC and one per address: joined, each MAC would come with every address.
	rows, err := d.opt.DB.QueryContext(ctx, `SELECT d.id, d.policy_id, m.mac, ''
		FROM device d JOIN device_mac m ON m.device_id = d.id WHERE d.policy_id IS NOT NULL
		UNION ALL SELECT d.id, d.policy_id, '', a.ip
		FROM device d JOIN device_addr a ON a.device_id = d.id WHERE d.policy_id IS NOT NULL`)
	if err != nil {
		return fmt.Errorf("load the devices' policies: %w", err)
	}
	defer func() { _ = rows.Close() }()
	d.policies.drop(func(assigned) bool { return true })
	for rows.Next() {
		var (
			id, policy int64
			mac, ip    string
		)
		if err := rows.Scan(&id, &policy, &mac, &ip); err != nil {
			return fmt.Errorf("load the devices' policies: %w", err)
		}
		d.policies.set(id, policy, []string{mac}, d.parse(id, ip)...)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("load the devices' policies: %w", err)
	}
	if err := d.loadFrozen(ctx); err != nil {
		return fmt.Errorf("load the frozen devices: %w", err)
	}
	return nil
}

// parse returns a stored address, none for "" or an invalid one.
func (d *Devices) parse(device int64, ip string) []netip.Addr {
	if ip == "" {
		return nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		d.opt.Log.Warn("device has an invalid address", "device", device, "err", err)
		return nil
	}
	return []netip.Addr{addr}
}

// SetPolicy puts a device into a policy, 0 stands for the default one.
func (d *Devices) SetPolicy(ctx context.Context, deviceID, policyID int64) error {
	if policyID == 0 {
		policyID = filter.DefaultPolicy
	}
	d.mu.Lock() // the order of the writes is that of the changes in memory
	defer d.mu.Unlock()
	k, err := d.storePolicy(ctx, deviceID, policyID)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnknownPolicy) {
		return err
	}
	if err != nil {
		return fmt.Errorf("set a device's policy: %w", err)
	}
	d.policies.set(deviceID, k.policy, k.macs, k.ips...)
	return nil
}

// storePolicy writes a device's policy and returns what the device is known by.
func (d *Devices) storePolicy(ctx context.Context, id, policy int64) (known, error) {
	tx, err := d.opt.DB.BeginTx(ctx, nil)
	if err != nil {
		return known{}, err
	}
	defer func() { _ = tx.Rollback() }()
	// The default policy is stored as NULL, never as its id.
	res, err := tx.ExecContext(ctx, `UPDATE device SET policy_id = nullif(?, ?) WHERE id = ?`,
		policy, filter.DefaultPolicy, id)
	if errors.Is(err, sqlite3.CONSTRAINT_FOREIGNKEY) {
		return known{}, ErrUnknownPolicy
	}
	if err != nil {
		return known{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return known{}, err
	} else if n == 0 {
		return known{}, ErrNotFound
	}
	k, err := d.known(ctx, tx, id)
	if err != nil {
		return known{}, err
	}
	return k, tx.Commit()
}

// known is what policies and frozen hold of a device: its policy, its frozen domains and all it is recognised by.
type known struct {
	policy int64
	frozen map[string]struct{} // nil: it is not frozen
	macs   []string
	ips    []netip.Addr
}

func (d *Devices) known(ctx context.Context, tx *sql.Tx, id int64) (known, error) {
	var policy int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(policy_id, ?) FROM device WHERE id = ?`, filter.DefaultPolicy, id).
		Scan(&policy); err != nil {
		return known{}, err
	}
	domains, err := frozenDomains(ctx, tx, id)
	if err != nil {
		return known{}, err
	}
	k := known{policy: policy, frozen: domains}
	rows, err := tx.QueryContext(ctx, `SELECT mac, '' FROM device_mac WHERE device_id = ?1
		UNION ALL SELECT '', ip FROM device_addr WHERE device_id = ?1`, id)
	if err != nil {
		return known{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var mac, ip string
		if err := rows.Scan(&mac, &ip); err != nil {
			return known{}, err
		}
		if mac != "" {
			k.macs = append(k.macs, mac)
		}
		k.ips = append(k.ips, d.parse(id, ip)...)
	}
	return k, rows.Err()
}

// PolicyRemoved puts the devices of a deleted policy into the default one, as the database did when it was deleted.
func (d *Devices) PolicyRemoved(policyID int64) {
	d.mu.Lock() // after a SetPolicy or Resolve that still found it
	defer d.mu.Unlock()
	d.policies.drop(func(a assigned) bool { return a.policy == policyID })
}

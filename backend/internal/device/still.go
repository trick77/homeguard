package device

import (
	"context"
	"fmt"
	"net/netip"
)

// StillAt returns those of a device's addresses that nobody else is known to have now: a lease may have gone to someone
// who never asks, and then the database still has it as this device's. One the neighbour table does not hold stays in.
func (d *Devices) StillAt(ctx context.Context, id int64, ips []netip.Addr) ([]netip.Addr, error) {
	if d.opt.MAC == nil {
		return ips, nil
	}
	var out []netip.Addr
	for _, ip := range ips {
		if mac, ok := d.opt.MAC(ip); ok {
			// Its own, or nobody's yet and it has none: then it was only ever known by its address.
			var own bool
			if err := d.opt.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM device_mac WHERE mac = ?1 AND device_id = ?2)
				OR NOT EXISTS (SELECT 1 FROM device_mac WHERE mac = ?1 OR device_id = ?2)`, mac, id).Scan(&own); err != nil {
				return nil, fmt.Errorf("look who has a device's address: %w", err)
			}
			if !own {
				continue
			}
		}
		out = append(out, ip)
	}
	return out, nil
}

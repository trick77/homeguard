package store

// AddrOrder puts the addresses of a device in the order they are shown in: IPv4 first, a person tells a device by that
// one and it stays, then the last seen.
const AddrOrder = `instr(ip, ':') > 0, last_seen DESC, ip`

// DeviceAddr is the first address of a device d, "" for none.
const DeviceAddr = `coalesce((SELECT ip FROM device_addr WHERE device_id = d.id ORDER BY ` + AddrOrder + ` LIMIT 1), '')`

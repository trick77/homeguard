package store

// DeviceLabel is what a device d is shown as: its name, and when another device has the same one, the end of its MAC,
// without a MAC its address. "" without a name. Only ever shown, never stored: devices are recognised by name.
// A long name is cut where something follows, else a message would cut off what tells the two apart: at most
// MaxTwinLabel characters then.
const DeviceLabel = `(CASE WHEN d.name <> '' AND EXISTS (SELECT 1 FROM device twin
		WHERE twin.name = d.name COLLATE NOCASE AND twin.id <> d.id)
	THEN iif(length(d.name) > 40, substr(d.name, 1, 39) || '…', d.name) ||
		coalesce('` + "\u2002·\u2002" + `' || coalesce(substr(nullif(d.mac, ''), -5),
			-- As AddrOrder has it. An ORDER BY would show in the plan of the query log, where a sort is a mistake.
			(SELECT ip FROM (SELECT ip, max(last_seen + iif(instr(ip, ':'), 0, 1 << 60)) FROM device_addr
				WHERE device_id = d.id))), '')
	ELSE d.name END)`

// MaxTwinLabel is a cut name, what separates it and the longest IPv6 address.
const MaxTwinLabel = 40 + 3 + 39

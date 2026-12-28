#!/bin/sh
# Run by pkg before a removal, and before an update too: post-install starts the service again then.
# homeguard.env, /etc/rc.conf.d/homeguard and /var/db/homeguard stay.

if service homeguard onestatus >/dev/null 2>&1; then
	service homeguard onestop || true
fi

exit 0

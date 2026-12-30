#!/bin/sh
# What the page Services > Homeguard needs as root, run by configd. The switch is the start script's own, kept nowhere
# else: a second copy in the OPNsense configuration could drift from it (an old backup restored, a reinstall), and the
# home would boot without DNS.

# shellcheck source=/dev/null
. /etc/rc.subr

load_rc_config homeguard
: "${homeguard_enable:=NO}"
: "${homeguard_env_file:=/usr/local/etc/homeguard/homeguard.env}"

case $1 in
enabled)
	if checkyesno homeguard_enable; then echo yes; else echo no; fi
	;;
enable)
	sysrc -f /etc/rc.conf.d/homeguard homeguard_enable=YES >/dev/null
	;;
disable)
	sysrc -f /etc/rc.conf.d/homeguard homeguard_enable=NO >/dev/null
	;;
address)
	# This one value only: the file holds the secret key.
	# shellcheck source=/dev/null
	. "$homeguard_env_file"
	echo "$BACKEND_ADDR"
	;;
check)
	# The start script sees only the supervisor, which stays up over a homeguard that exits at once (port 53 taken, a
	# wrong value). The UI answers only once the DNS addresses are taken.
	set -a
	# shellcheck source=/dev/null
	. "$homeguard_env_file"
	set +a
	tries=20
	until /usr/local/sbin/homeguard healthcheck >/dev/null 2>&1; do
		tries=$((tries - 1))
		[ "$tries" -gt 0 ] || exit 1
		sleep 1
	done
	;;
*)
	echo "usage: $0 enabled|enable|disable|address|check" >&2
	exit 1
	;;
esac

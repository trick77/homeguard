#!/bin/sh
# Run by pkg after an install and after an update.

env_file=/usr/local/etc/homeguard/homeguard.env
data_dir=/var/db/homeguard

mkdir -p "$data_dir" && chown root:wheel "$data_dir" && chmod 0700 "$data_dir" || exit 1

# Never touch an existing file: a new key makes stored channels unreadable and signs everyone out.
if [ ! -e "$env_file" ]; then
	# Written beside it and moved, so that a failure leaves no half file that the next run would keep.
	(
		umask 077
		key=$(openssl rand -hex 32) && [ -n "$key" ] &&
			sed "s/^BACKEND_SECRET_KEY=\$/BACKEND_SECRET_KEY=$key/" "$env_file.sample" >"$env_file.new" &&
			mv "$env_file.new" "$env_file"
	) || {
		rm -f "$env_file.new"
		echo "homeguard: could not write $env_file" >&2
		exit 1
	}
fi

# Restart, not start: on an update the old process would keep running.
if service homeguard enabled; then
	# Through configd where it knows the service already: pkg kills what its scripts leave running, a process started by
	# configd is not one of those. Before configd's own restart below, for the same reason.
	reply=
	if [ -x /usr/local/sbin/configctl ]; then
		reply=$(/usr/local/sbin/configctl homeguard restart 2>/dev/null)
	fi
	if [ "$reply" != OK ]; then
		service homeguard restart || true
	fi
fi

# OPNsense only: configd reads its actions at its start.
if [ -f /usr/local/etc/rc.d/configd ]; then
	service configd restart || true
fi

exit 0

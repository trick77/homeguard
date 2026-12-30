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

# A daemon writes its pid file shortly after its start command has returned.
running()
{
	for _ in 1 2 3 4 5; do
		service "$1" status >/dev/null 2>&1 && return 0
		sleep 1
	done
	return 1
}

# OPNsense only: the page Services > Homeguard shows once the caches of the menu and the access rights are flushed.
if [ -x /usr/local/etc/rc.configure_plugins ]; then
	/usr/local/etc/rc.configure_plugins POST_INSTALL || true
fi

# OPNsense only: does the running configd know the service? The status names it in every state, the errors of configd
# and configctl do not.
known=
if [ -x /usr/local/sbin/configctl ]; then
	case $(/usr/local/sbin/configctl homeguard status 2>/dev/null) in
	*homeguard*) known=yes ;;
	esac
fi
# And all of its actions? An update can bring new ones. This one does nothing and answers OK.
current=
if [ -n "$known" ] && [ "$(/usr/local/sbin/configctl homeguard reload 2>/dev/null)" = OK ]; then
	current=yes
fi

# Restart, not start: on an update the old process would keep running.
if service homeguard enabled; then
	# Through configd where it knows the service: pkg kills what its scripts leave running, a process started by configd
	# is not one of those.
	reply=
	if [ -n "$known" ]; then
		reply=$(/usr/local/sbin/configctl homeguard restart 2>/dev/null)
	fi
	if [ "$reply" != OK ]; then
		service homeguard restart || true
	fi
fi

# configd reads its actions at its start. Only where it lacks them: restarted from here, pkg may kill it.
if [ -f /usr/local/etc/rc.d/configd ] && [ -z "$current" ]; then
	service configd restart || true
fi

if service homeguard enabled && ! running homeguard; then
	echo "homeguard: WARNING: homeguard is not running, start it: service homeguard start" >&2
fi
if [ -f /usr/local/etc/rc.d/configd ] && ! running configd; then
	echo "homeguard: WARNING: configd is not running, start it: service configd start" >&2
fi

exit 0

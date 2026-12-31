#!/bin/sh
# Installs the release homeguard has downloaded, and puts the old one back when the new one does not answer. Started by
# homeguard, detached: pkg stops homeguard on the way.
#
#   update.sh <directory> <database> <version>
#
# The directory holds new.pkg, old.pkg and app.db, a copy of the database: a new release may have changed the real one in
# a way the old release cannot read. What became of it goes into the file result: "<outcome> <version>".

dir=$1
db=$2
version=$3
control=$(dirname "$0")/control.sh
# Seconds a release gets to answer: it may rebuild a large database at its first start.
patience=${UPDATE_PATIENCE:-120}

result()
{
	echo "update to $version: $1"
	echo "$1 $version" >"$dir/result.new" && mv "$dir/result.new" "$dir/result"
}

tidy()
{
	rm -f "$dir/new.pkg" "$dir/old.pkg" "$dir/app.db"
}

# By the clock, not by tries: one against a release that hangs takes far longer than one against a release that is down.
answers()
{
	end=$(($(date +%s) + patience))
	until timeout 30 /bin/sh "$control" check; do
		[ "$(date +%s)" -lt "$end" ] || return 1
		sleep 1
	done
}

# post-install starts only an enabled service, and this one ran.
start()
{
	service homeguard onestatus >/dev/null 2>&1 || service homeguard onestart
}

# The start script waits for ever for a release that hangs, and so does its supervisor. That one goes first, it would
# start homeguard again.
stop()
{
	timeout 30 service homeguard onestop
	pkill -KILL -F /var/run/homeguard.pid 2>/dev/null
	pkill -KILL -x homeguard
}

# pkg may take configd down with it, see post-install.
configd()
{
	service configd status >/dev/null 2>&1 || service configd start
}

# Moved, not copied: that needs no space. The journal belongs to the database that goes.
restore()
{
	rm -f "$db-wal" "$db-shm" && mv "$dir/app.db" "$db"
}

# In a function: pkg replaces this file while it runs, the shell must have read all of it.
main()
{
	before=$(pkg query %v homeguard)
	if pkg add -f "$dir/new.pkg"; then
		start
		if answers; then
			configd
			result ok
			tidy
			return
		fi
	elif [ "$(pkg query %v homeguard)" = "$before" ] && service homeguard onestatus >/dev/null 2>&1; then
		# Refused before anything was touched, by a firmware update that holds pkg's lock for one.
		result failed
		tidy
		return
	fi

	echo "update to $version: it does not answer, going back to $before"
	stop
	back=yes
	restore || back=
	pkg add -f "$dir/old.pkg"
	[ "$(pkg query %v homeguard)" = "$before" ] || back=
	# Whatever is installed now: any DNS is better than none.
	start
	configd
	answers || back=
	if [ -n "$back" ]; then
		result rolled_back
		tidy
	else
		# The files stay, for whoever repairs it by hand.
		result broken
	fi
}

main 2>&1 | logger -t homeguard
exit 0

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

result()
{
	echo "update to $version: $1"
	echo "$1 $version" >"$dir/result.new" && mv "$dir/result.new" "$dir/result"
}

# Patient: a release may rebuild a large database at its first start. One check waits 20 seconds.
answers()
{
	for _ in 1 2 3 4 5 6; do
		/bin/sh "$control" check && return 0
	done
	return 1
}

# post-install starts only an enabled service, and this one ran.
start()
{
	service homeguard onestatus >/dev/null 2>&1 || service homeguard onestart
}

# pkg may take configd down with it, see post-install.
configd()
{
	service configd status >/dev/null 2>&1 || service configd start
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
			rm -f "$dir/new.pkg" "$dir/old.pkg" "$dir/app.db"
			return
		fi
	elif [ "$(pkg query %v homeguard)" = "$before" ] && service homeguard onestatus >/dev/null 2>&1; then
		# Refused before anything was touched, by a firmware update that holds pkg's lock for one.
		result failed
		rm -f "$dir/new.pkg" "$dir/old.pkg" "$dir/app.db"
		return
	fi

	echo "update to $version: it does not answer, going back to $before"
	service homeguard onestop
	# The journal belongs to the database that goes.
	cp "$dir/app.db" "$db.old" && rm -f "$db-wal" "$db-shm" && mv "$db.old" "$db"
	pkg add -f "$dir/old.pkg"
	start
	configd
	if answers; then
		result rolled_back
		rm -f "$dir/new.pkg" "$dir/old.pkg" "$dir/app.db"
	else
		# The files stay, for whoever repairs it by hand.
		result broken
	fi
}

main 2>&1 | logger -t homeguard
exit 0

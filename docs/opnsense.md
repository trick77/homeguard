# Homeguard on OPNsense

A package for amd64. Every command runs as root in the router's shell.

The path of a query is fixed:

- Clients and the router itself (127.0.0.1) ask homeguard on port 53, homeguard asks `BACKEND_UPSTREAMS`.
- Local names and reverse lookups go from homeguard to Unbound on port 53530.

## Install

1. In the GUI, before the first start:
   - Services > Unbound DNS > General: Listen Port 53530. Otherwise port 53 is taken.
   - Services > Unbound DNS > Query Forwarding: "Use System Nameservers" off, or external resolvers only. The system's
     resolver is homeguard: forwarding to it is a loop.
   - System > Settings > General: leave one external DNS server in the list for now. Until homeguard runs, the router
     resolves the download's name through it.
2. Install the package:

   ```sh
   fetch https://github.com/trick77/homeguard/releases/latest/download/homeguard-freebsd-amd64.pkg && pkg add ./homeguard-freebsd-amd64.pkg
   ```

   Then `service configd status`: not running, `service configd start`. The GUI starts and stops services through it.

3. Fill in `/usr/local/etc/homeguard/homeguard.env`, every line is explained there. `BACKEND_UPSTREAMS` is required.
   `BACKEND_LOCAL_UPSTREAM` is set to Unbound on port 53530, `BACKEND_LOCAL_DOMAINS` is the router's own domain. The
   secret key is generated, leave it alone.

   A home with public IPv6 must put its prefix into `BACKEND_CLIENTS`, for example `2001:db8:1::/56`: once homeguard is
   enabled, OPNsense announces the router as IPv6 resolver, and homeguard answers REFUSED to sources outside the
   loopback, private and link-local ranges. When the provider changes the prefix, update it there and run
   `service homeguard restart`.

4. Enable and start it:

   ```sh
   sysrc -f /etc/rc.conf.d/homeguard homeguard_enable=YES && service homeguard start
   ```

5. Open `http://<router>:8080` and set the password at once: whoever comes first sets it.
6. System > Settings > General: remove the DNS servers, turn off "Allow DNS server list to be overridden by DHCP/PPP on
   WAN" and "Do not use the local DNS service as a nameserver for this system", save. `/etc/resolv.conf` then names
   127.0.0.1 alone. A server left there is asked past homeguard.

While homeguard is down the router itself has no DNS.

## Update

```sh
fetch https://github.com/trick77/homeguard/releases/latest/download/homeguard-freebsd-amd64.pkg && pkg add -f ./homeguard-freebsd-amd64.pkg
```

The env file and `/var/db/homeguard` stay, an enabled service restarts. `configd` is restarted on the first install
only. If homeguard or `configd` is not running at the end, a warning names it and the command that starts it.

## Remove

```sh
pkg delete homeguard
```

`/usr/local/etc/homeguard/homeguard.env`, `/etc/rc.conf.d/homeguard` and `/var/db/homeguard` stay, delete them by hand.
Then move Unbound back to port 53, or the network has no DNS.

## Notes

- Ports 53 and 8080 listen on every interface. Towards the outside OPNsense's default, block inbound on WAN, protects
  them. Whoever opens WAN rules must keep both ports out.
- Known limit, test it on the box: DNS listens on one wildcard socket. On FreeBSD a UDP answer may leave with the
  address of the outgoing interface instead of the one that was asked, the source cannot be pinned there as on Linux.
  Clients must ask the router's address in their own network. Asking another interface's address, a CARP or alias
  address, or a port forward of 53 to 127.0.0.1 can time out over UDP.
- It runs as root: FreeBSD lets only root bind port 53.
- System > Diagnostics > Services lists it: start, stop, restart. Start works once it is enabled (step 4).
- Logs go to syslog, tag `homeguard`: System > Log Files > General. A wrong value in the env file shows there, the
  service tries again every second.
- Devices are recognised by their MAC: the router sees ARP and NDP.

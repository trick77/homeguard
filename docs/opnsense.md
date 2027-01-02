# Homeguard on OPNsense

A package for amd64. Every command runs as root in the router's shell.

The path of a query is fixed:

- Clients and the router itself (127.0.0.1) ask homeguard on port 53, homeguard asks its upstreams.
- Local names and reverse lookups go from homeguard to Unbound on port 53530.

## Install

1. In the GUI, before the first start:
   - Services > Unbound DNS > General: Listen Port 53530. Otherwise port 53 is taken.
   - Services > Unbound DNS > Query Forwarding: "Use System Nameservers" off, or external resolvers only. The system's
     resolver is homeguard: forwarding to it is a loop.
   - System > Settings > General: leave one external DNS server in the list for now. Until homeguard runs, the router
     resolves the download's name through it.

   Does Unbound already run on another port, behind another DNS service on port 53? Then see
   [Replacing another DNS service](#replacing-another-dns-service) first.
2. Install the package:

   ```sh
   fetch https://github.com/trick77/homeguard/releases/latest/download/homeguard-freebsd-amd64.pkg && pkg add ./homeguard-freebsd-amd64.pkg
   ```

   Then `service configd status`: not running, `service configd start`. The GUI starts and stops services through it.

3. Fill in `/usr/local/etc/homeguard/homeguard.env`, every line is explained there. `BACKEND_UPSTREAMS` is required
   for the first start, for example `tls://192.0.2.1`; afterwards it is ignored, the upstreams are managed in the UI
   under Settings > DNS. `BACKEND_LOCAL_UPSTREAM` is set to Unbound on port 53530, `BACKEND_LOCAL_DOMAINS` is the router's own domain. The
   secret key is generated, leave it alone.

   `BACKEND_DNS_ADDR=:53` is enough for a router with one address per interface that redirects nothing. Name the
   addresses one by one when an interface has several (IPv6 usually does, a CARP or alias address counts) or when a port
   forward sends port 53 to 127.0.0.1, for example
   `BACKEND_DNS_ADDR=192.168.1.1:53,127.0.0.1:53,[fd00:1::1]:53,[::1]:53`. 127.0.0.1 must be among them: the router
   itself asks there. Only addresses that stay: one that is missing at a start keeps homeguard from starting, and the
   whole home is without DNS. Not one from a prefix the provider changes, an IPv6 client can ask a local one (fd00::/8).

   A home with public IPv6 must put its prefix into `BACKEND_CLIENTS`, for example `2001:db8:1::/56`: once homeguard is
   enabled, OPNsense announces the router as IPv6 resolver, and homeguard answers REFUSED to sources outside the
   loopback, private and link-local ranges. When the provider changes the prefix, update it there and run
   `service homeguard restart`.

4. Enable and start it: Services > Homeguard, tick Enable, Apply. From then on it starts at every boot. In the
   shell: `sysrc -f /etc/rc.conf.d/homeguard homeguard_enable=YES && service homeguard start`.

5. Open `http://<router>:8080` and set the password at once: whoever comes first sets it. Then switch on the
   lists you want, one against threats among them: until then nothing is blocked. The domains always allowed or blocked
   are on the same page.
6. System > Settings > General: remove the DNS servers, turn off "Allow DNS server list to be overridden by DHCP/PPP on
   WAN" and "Do not use the local DNS service as a nameserver for this system", save. `/etc/resolv.conf` then names
   127.0.0.1 alone. A server left there is asked past homeguard.

While homeguard is down the router itself has no DNS.

Homeguard asks clients for their Bonjour name with a UDP packet to port 5353 of the client: once a day a device whose
name is known, one without a name again at growing intervals, from 2 minutes up to once a day. A default setup needs no
rule for it, the traffic comes from the router itself. A rule that blocks it on an interface only costs the Bonjour name
there: devices are then recognised by the router's own names or merged by hand in the UI.

A device you have not named is also asked what it is, by itself: soon after it appears, without a result again at growing
intervals up to once a day, with one once a month, or a week where the language model guessed. Settings > Detection > Identify unknown devices switches that off;
Identify, in a device's details, asks at once and works all the same. What goes out, to the device alone:

- UDP: Bonjour (5353), UPnP (1900), NetBIOS (137), SNMP (161, with the community `public`), WS-Discovery (3702), CoAP
  (5683), TP-Link (9999, 20002).
- TCP: connections to about 60 ports, and to some of them a question that needs no login. Never a password.

An intrusion detection on that interface may report it as a port scan. Meanwhile homeguard listens to what devices tell the
DHCP server (host name, vendor class, the options asked for), it sends nothing there. What a device answers can go to the
language model, when one is set up.

## Devices with nothing but an IPv6 address

A device shows up with one IPv6 address (fd…), no MAC and no vendor: the address may be from a prefix the router does not
announce. Thread border routers, a HomePod or an Apple TV for example, announce one of their own in the home network. The
router has no address in it, so it never learns the MAC behind such an address. Mostly it is a second address of a device
that is listed already.

To check, with the first two groups of the address: `ndp -an | grep fd12:3456`. No output: the router knows nobody
there.

homeguard asks the home network's devices for their addresses by multicast DNS (Bonjour), every five minutes and when
such a device asks. One that answers is merged into the device it is, with its incidents and signals. Where either of the
two has a profile of its own, is muted, frozen or banned, homeguard only suggests it. The default rules of the LAN let the
answers in; rules that allow the LAN's own addresses alone may not, they come from link-local ones (fe80…) to UDP port
5353.

A device that never answers stays an entry of its own. What has not asked for 90 days, or for as long as the query log or
the history is kept if that is longer, is deleted, unless it has an incident, a signal or anything you set for it.

## Redirecting queries for other resolvers

Some devices ask a resolver of their own choice, whatever DHCP tells them. A rule on the router sends those queries to
homeguard. Settings > DNS > Redirect in homeguard checks whether that works, from a computer in the home network.

Firewall > NAT > Destination NAT, add a rule, save, Apply.

| Field | Value |
| --- | --- |
| Interface | the home network's, for example LAN |
| Version | IPv4 |
| Protocol | TCP/UDP |
| Invert Destination | on |
| Destination Address | This Firewall |
| Destination Port | 53 |
| Redirect Target IP | the router's own address in that network, for example 192.168.1.1 |
| Redirect Target Port | 53 |
| Firewall rule | Pass |

- One rule per network, each with the router's address there. One rule for several networks sends all of them to one
  address, and with `BACKEND_DNS_ADDR=:53` the answer may leave with another (see [Notes](#notes)): the device drops it.
  The check then says that no answer gets back.
- IPv6 needs a second rule with Version IPv6 and an IPv6 address of the router in that network that stays, not one from
  a prefix the provider changes. An interface mostly has several IPv6 addresses, so `:53` is not enough here either:
  name the addresses in `BACKEND_DNS_ADDR` one by one (step 3 of [Install](#install)), this one and 127.0.0.1 among them.
  Devices ask from their public IPv6 address: its prefix belongs into `BACKEND_CLIENTS`, or they are refused.
- "This Firewall", inverted, leaves queries for the router itself alone.
- The router's own queries never pass the rule, homeguard reaches its upstreams as before.

A redirect does not catch encrypted DNS. "DNS stays here" in a profile refuses the known resolvers by name.

## Replacing another DNS service

For a router where another service holds port 53 and Unbound, on a port of its own, resolves for it. Unbound stays as it
is, so its overrides and forwardings keep working.

1. Install the package (step 2 above). It does not start yet.
2. Fill in `homeguard.env` as in step 3 above, `BACKEND_LOCAL_DOMAINS` and `BACKEND_CLIENTS` too, but point both
   `BACKEND_UPSTREAMS` and `BACKEND_LOCAL_UPSTREAM` at Unbound, for example `127.0.0.1:5335`. Take the addresses the old
   service listens on into `BACKEND_DNS_ADDR`: `sockstat -46l -p 53`.
3. Stop and disable the old service in the GUI, which writes its start file: a change by hand would not last. Then
   enable and start homeguard (step 4 above) and set the password (step 5).
4. Skip step 6 while Unbound forwards to the system's nameservers: without them it has nobody to ask, and with 127.0.0.1
   as the only one it asks homeguard, a loop.

Back: Services > Homeguard, untick Enable, Apply, then enable the old service.

## Update

Homeguard says on its overview when there is a newer release. Settings > System > Updates installs it: "Update now".
DNS is down for a moment. If the new release does not answer within about 2 minutes, the old one comes back, with the
database as it was before the update. What happened is in syslog, tag `homeguard`. If going back fails too, both
packages are in `/var/db/homeguard/update`, and `app.db` with them if the database was not put back.

By hand:

```sh
fetch https://github.com/trick77/homeguard/releases/latest/download/homeguard-freebsd-amd64.pkg && pkg add -f ./homeguard-freebsd-amd64.pkg ; service configd status || service configd start
```

System > Firmware does not list new releases, the package comes from no repository.

The env file and `/var/db/homeguard` stay, an enabled service restarts. `configd` is restarted on the first install
and when an update brings new actions for it; `pkg` may stop it again after its last look, hence the check behind the
update. If homeguard or `configd` is not running at the end, a warning names it and the command that starts it.

## Remove

```sh
pkg delete homeguard
```

`/usr/local/etc/homeguard/homeguard.env`, `/etc/rc.conf.d/homeguard` and `/var/db/homeguard` stay, delete them by hand.
Then move Unbound back to port 53, or the network has no DNS.

## Notes

- As delivered, ports 53 and 8080 listen on every interface. Towards the outside OPNsense's default, block inbound on
  WAN, protects them. Whoever opens WAN rules must keep both ports out.
- Behind a reverse proxy on the router: `BACKEND_ADDR=127.0.0.1:8080`. Every login then comes from 127.0.0.1: the
  brake on wrong passwords counts all devices as one, and one that keeps guessing locks the others out meanwhile.
- Known limit of `BACKEND_DNS_ADDR=:53`: it is one socket for all addresses. On FreeBSD a UDP answer may leave with
  another address than the one that was asked, the source cannot be pinned there as on Linux, and the client times out.
  Addresses named one by one each have their own socket and answer from it.
- It runs as root: FreeBSD lets only root bind port 53.
- System > Diagnostics > Services lists it: start, stop, restart. Start works once it is enabled (step 4).
- A backup of the OPNsense configuration holds nothing of homeguard, not even whether it is enabled. Its own: Settings >
  System in homeguard, and a copy of `/usr/local/etc/homeguard/homeguard.env`, whose key decrypts the notification
  channels.
- Logs go to syslog, tag `homeguard`: System > Log Files > General. A wrong value in the env file shows there, the
  service tries again every second.
- Password forgotten? This removes it, then open the UI at once, whoever comes first sets the new one:
  `env BACKEND_DATA_DIR=/var/db/homeguard homeguard reset-password && service homeguard restart`
- Devices are recognised by their MAC: the router sees ARP and NDP.

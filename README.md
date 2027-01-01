# Homeguard

A filtering DNS proxy for the home network. Nuisances such as trackers are blocked silently. A threat is blocked too, opens an
incident and notifies, and behaviour that is unusual for a device is signalled. A package for OPNsense with a web UI of
its own.

![The overview: an open incident, figures and the queries of the last 24 hours](docs/overview.png)

- **Lists** against nuisances and threats, chosen in the UI, plus domains you always allow or block.
- **Profiles** per device: which lists, Safe Search, blocked services with free times.
- **Devices**: freeze one to the domains it has used so far, or ban it.
- **Detection**: learns what is normal for each device and signals what is not. A language model rates the signals and
  explains incidents; without its key blocking works the same, but signals stay unrated.
- **Query log**: what each device asked for, why a name was blocked and whose network an answer is in. Block or allow a
  name right there.
- **Upstreams** plain or encrypted (DNS over TLS, DNS over HTTPS). DNS routes ask another resolver for the names of a
  list.

## Install

On the OPNsense router itself, amd64: see [docs/opnsense.md](docs/opnsense.md). Unbound has to leave port 53 first, so
read it before you install.

The UI speaks plain http: keep it in the home network.

## Update

Settings and data stay. DNS is away for a moment while it restarts. The overview says when there is a newer release;
what changed is in the [releases](https://github.com/trick77/homeguard/releases).

Settings > System > Updates in the UI, or as root in the router's shell:

```sh
fetch https://github.com/trick77/homeguard/releases/latest/download/homeguard-freebsd-amd64.pkg && pkg add -f ./homeguard-freebsd-amd64.pkg ; service configd status || service configd start
```

## Backup

Settings > System in the UI. Keep a copy of the env file with it: its `BACKEND_SECRET_KEY` decrypts the notification
channels.

## Password forgotten

This removes it, as root in the router's shell. Then open the UI at once and set a new one:

```sh
env BACKEND_DATA_DIR=/var/db/homeguard homeguard reset-password && service homeguard restart
```

## Development

Go in `backend/`, React in `ui/`. `make hooks` once per clone, `make check` runs everything CI checks, `make build`
builds the server with the UI embedded, `make sim` runs it on a simulated home network (Linux).

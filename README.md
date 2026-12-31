# Homeguard

A filtering DNS proxy for the home network. Ads are blocked silently. A threat is blocked too, opens an incident and
notifies, and behaviour that is unusual for a device is signalled. One binary with its web UI, as a container image or a
package for OPNsense.

![The overview: an open incident, figures and the queries of the last 24 hours](docs/overview.png)

- **Lists** against ads and threats, chosen in the UI, plus domains you always allow or block.
- **Profiles** per device: which lists, Safe Search, blocked services with free times.
- **Detection**: learns what is normal for each device and signals what is not. A language model rates the signals and
  explains incidents; without its key blocking works the same, but signals stay unrated.
- **Upstreams** plain or encrypted (DNS over TLS, DNS over HTTPS).

## Install with Docker Compose

On a Linux server in the home network. Port 53 must be free on its address.

1. Fetch the two files and prepare the data directory:

   ```sh
   mkdir -p homeguard/data && cd homeguard
   curl -fsSLO https://raw.githubusercontent.com/trick77/homeguard/master/compose.yaml
   curl -fsSL -o .env https://raw.githubusercontent.com/trick77/homeguard/master/.env.example
   sudo chown 65532:65532 data
   ```

2. Fill in `.env`, every line is explained there. Required:
   - `BIND_IP`: this server's address in the home network
   - `BACKEND_SECRET_KEY`: from `openssl rand -hex 32`
   - `BACKEND_UPSTREAMS`: for example `tls://192.0.2.1`, for the first start only

3. Start it:

   ```sh
   docker compose pull && docker compose up -d
   ```

4. Open `http://<BIND_IP>:3080` and set the password at once: whoever comes first sets it. Then switch on the lists you
   want, one against threats among them: until then nothing is blocked.
5. Enter `BIND_IP` as the DNS server in the router's DHCP settings.

The UI speaks plain http: keep it in the home network.

In this setup devices are recognised by their IP address: the container does not see their MAC.

## Install on OPNsense

A package for amd64, see [docs/opnsense.md](docs/opnsense.md). Unbound has to leave port 53 first, so read it before you
install.

## Update

Settings and data stay. DNS is away for a moment while it restarts. The overview says when there is a newer release;
what changed is in the [releases](https://github.com/trick77/homeguard/releases).

Docker Compose, in the directory with `compose.yaml`:

```sh
docker compose pull && docker compose up -d
```

OPNsense: Settings > System > Updates in the UI, or as root in the router's shell:

```sh
fetch https://github.com/trick77/homeguard/releases/latest/download/homeguard-freebsd-amd64.pkg && pkg add -f ./homeguard-freebsd-amd64.pkg ; service configd status || service configd start
```

## Backup

Settings > System in the UI. Keep a copy of the env file with it: its `BACKEND_SECRET_KEY` decrypts the notification
channels.

## Password forgotten

This removes it, then open the UI at once and set a new one:

```sh
docker compose exec homeguard /homeguard reset-password && docker compose restart homeguard
```

On OPNsense see the [notes](docs/opnsense.md#notes).

## Development

Go in `backend/`, React in `ui/`. `make hooks` once per clone, `make check` runs everything CI checks, `make build`
builds the server with the UI embedded, `make sim` runs it on a simulated home network (Linux).

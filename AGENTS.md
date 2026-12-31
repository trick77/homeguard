# Homeguard

Filtering DNS proxy for a home network. Go backend (`backend/`), React UI (`ui/`) embedded in the binary, one image.

## Rules

- Commit subjects + PR titles: Go style `area: what` (`dnsproxy: …`, `filter: …`, `ui: …`, `repo: …`), gated by ship; release notes list them by area.
- Fresh clone: `make hooks` before the first push (no Makefile: `go run github.com/trick77/ship@master hooks`; check, conform and init install it too); without the pre-push hook a push skips the gate.
- Database: read `docs/schema.md` first (generated, its header has the command).
- Never name comparable software (other DNS filters) in code, docs, UI or commits. Resolvers, blocklists and routers may be named.
- Stored names (database file, cookie, setting keys) never carry the product's name: a rename would lose data and sessions.
- Change touches what DNS traffic produces or how it is shown (query path, device recognition, lists and blocking, detectors, incidents, notifications, statistics, the views of those) → run `make sim` and look at the result in its UI. Not for copy, colours, layout, docs, CI, packaging.
- Debugging a running instance: `curl -H "Authorization: Bearer $BACKEND_API_TOKEN" http://<host>:3080/api/v1/...`, GET only; routes in `backend/internal/httpapi/server.go`.

## Why it is this way

- Two classes, never mixed: ads block silently, never notify; a threat opens an incident, notifies and, when a list knows it, blocks. A notification for an ad would train the owner to ignore them.
- Behaviour signal = "suspicious", never red: red is for threats. A single one never notifies at once, it waits for the digest; except on a freshly registered domain (owner's decision).
- Learning phase files what it sees as normal for the device: one that arrives infected stays unnoticed for that behaviour. Accepted, the alternative floods on day one.
- "New destination" counts only for quiet devices: a laptop asks for dozens of new domains a day.
- RDAP only for domains that already raised a signal: the registry sees the name.
- Address details only for an opened incident's addresses, on a click, and once a day, or when they changed, for the home's own public addresses and its IPv6 network (owner's decision; the network because each device has an address of its own there, an infected one would go unseen): the gateway sees the address, quota is 1000 a month. They only show: never open, raise or notify anything, never reach the model. Red there without an incident is the owner's decision.
- Incidents never depend on the query log: it drops under load, an incident must not. Look-back alone reads it too, best effort (owner's decision); a find that ever had an incident never comes back.
- "No anomalies detected" never while detection is blind (no threat list, list never loaded, entries dropped): then "Detection is limited".
- Model is not optional, no switch: without it, failing or over budget, DNS and signals go on unrated and it is "Detection is limited".
- Threat notifications are bundled per device: the first at once, further names within 10 minutes as one message. A page with dozens of listed hosts sent dozens of pushes, which trains the owner to ignore them too. A hit a pause let through still goes out at once. Decoys and look-back finds go by the same window, the message says which is which.
- Model only damps, only `new_destination` and `beacon`, only on a domain whose registration date is known and old: names are the attacker's text, one could talk itself harmless, and a registry never knows a name below a private suffix (owner's decision; unknown age never damps, so without the registry lookup nothing is damped). Never opens or raises anything, never makes a figure: text with a digit is dropped.
- Every choice is spelled out in the prompt, in the schema's enum alone models mix them up. Names go in as JSON data only.
- Model never on the query path. A signal waits at most 2 minutes for its verdict, then it counts; a late verdict only shows.
- Verdicts through chat with a schema, not llmwire's `Decide` (owner's decision).
- Channel URLs hold credentials: never in an API answer or log line; they leave the system only encrypted, in the backup.
- API token only reads, never the backup (it holds the encrypted channel URLs): it sits in an env file and travels over plain http, so it must not be worth the password (owner's decision).
- Device = its MACs where the neighbour table is visible (native Linux, host network), else its IP; in the default compose the container sees only the bridge. A policy ("profile" in the UI) hangs on that: an unknown MAC, or a new IP there, is a new device in the default policy. So the default is the strict one.
- A changed MAC (private address rotation) is recognised by the name the device reports (router's reverse name, Bonjour by unicast to port 5353). That name is the device's own text, so it merges by itself only where nothing is to be gained: both in the default policy, neither muted nor with anything the owner declared normal, the known one silent for the 10 minutes since the new one appeared, MACs random or not visible on both sides, no factory name. A reverse name made from the address counts for nothing: it goes with the lease. Otherwise a suggestion, the owner decides (owner's decision). "Different device" on either of the two ends both, merge and suggestion, for good. A merge cannot be undone.
- Identify asks the device itself, on a click only, and only shows: never names, merges, stores, reaches the model (owner's decision). Its answers are the device's own text, it could talk itself into a known one.
- Identify sends to IPv6 on-link only: a Thread border router (HomePod, Apple TV) announces a prefix of its own (fd…) in the LAN, the gateway has no address in it, so no MAC, and packets there leave to the provider.
- Threat lists are never per policy: detection stays the same for every device, "Detection is limited" stays a statement about the whole network.
- An allow list counts against ads lists only, never a threat list: a third party must not unlock a threat, the owner's own allow domains do.
- A pause lets everything through but still reports: a threat hit opens its incident and notifies, saying it was not blocked. What a list would have blocked stays out of the device profile.
- Decoys follow every threat's rules: a pause lets one through and says "not blocked", the owner's allow wins.
- Freeze is a snapshot of registrable domains, everything below one stays reachable: CDN and update hosts change. Price: a shared parent domain stays open.
- Freeze is enforced by MAC only, never by IP: an address moves to another device (owner's decision). MAC not visible → not enforced. Frozen devices never merge by themselves: a device's own reported name must not lift or move a block.
- A pause lifts freeze and "DNS stays here", unlike Safe Search (owner's decision).
- A ban refuses a device every name, by MAC only like freeze (by address it would miss IPv6, those change daily). Neither a pause nor the owner's allow or rewrite lifts it: they are about names, the ban is about the device. A threat it asks for still opens an incident and notifies (owner's decisions). Never answered REFUSED: clients would turn to their second resolver. Gap, accepted: an address the neighbour table does not hold yet (new IPv6 one, device just woken) gets real answers for about 2 seconds, and the client keeps them for their TTL.
- A dismissed `frozen` signal stays quiet for 7 days: the device keeps retrying, the owner said keep refusing.
- `bypass` never escalates and is raised while learning too: it says something about visibility, not danger.
- Private Relay raises no `bypass`: Apple devices look up its names with the relay switched off too, the lookup proves nothing (seen on every one in the owner's home). "DNS stays here" still refuses them.
- `vpn` counts only the hosts a VPN's app talks to, never its website: ads and reviews lead there too. Before adding a host: load the website in a browser, does it call the host itself? `api.ivpn.net` and `api.windscribe.com` are out for that. WARP yes, Tailscale no: that one mostly links the owner's own devices (owner's decision).
- `vpn` goes by `bypass`'s rules and only shows, no block (owner's decision). No signal is no proof of no VPN: apps ship fixed addresses (Mullvad, IVPN) or fall back to encrypted DNS (Proton), a plain WireGuard config asks nothing.
- "DNS stays here" answers NXDOMAIN, not 0.0.0.0: the documented way to make Private Relay stand down. Resolver names ship in the binary, no filtering services among them (naming rule above).
- Resolver names of a downloaded list are refused there too, but raise no `bypass`: nobody checked them, a device's harmless lookup would look like one (owner's decision). They cover filtering services without the binary naming any.
- Safe Search redirects, never inspects: only the exact names a provider documents, never those below (a provider warns its subdomains break). They ship in the binary, never downloaded: a foreign file would redirect answers.
- Search engines without a safe-search name are blocked while it is on, else switching the engine bypasses it (owner's decision).
- Search-engine lists only add blocks to those: a rule at or above a redirected name does not count, in the owner's own list too (owner's decision; "Always blocked" is the way to block a provider), and a list's exception never lifts a built-in block.
- A pause does not lift Safe Search: a redirect blocks nothing; the blocked engines do pass (owner's decision). The owner's allow domain lifts only such a block, never the redirect; the owner's rewrite and every block win over the redirect.
- Safe Search fails closed: safe-search name does not resolve → SERVFAIL, never the unfiltered address. Every other record type of a redirected name is empty: a browser would take the real address from the HTTPS record.
- Safe Search limits, accepted: own encrypted DNS by a fixed address (by name "DNS stays here" refuses the known ones), a VPN, an app with pinned addresses, a device in the wrong profile after a MAC change get past it.
- Services (TikTok …): own list, kept by hand, ships in the binary, never downloaded (owner's decision). Before adding a name: does it still resolve, does it serve only that service? A shared CDN domain blocks half the net, so exact names there.
- A service is blocked except in the profile's free times (owner's decision, not the other way round). Free times count for services only, never for lists or a threat. A pause lifts the block, the owner's allow domain too.
- Service block goes before the freeze: a `frozen` signal for every try would say nothing new.
- An answer in a free time never outlives it (TTL cut), else the clients' caches prolong it. Open connections go on: DNS cannot cut them.
- Rebinding protection (public name → address at home) is a switch, off by default (owner's decision): homes with a public domain of their own would lose their devices. Silent, no incident: nearly every hit is such a domain or a sloppy vendor. Left alone on purpose: 0.0.0.0 (a filtering upstream's block), 127.0.0.2 and up (mail block lists answer there), 100.64.0.0/10 (overlay VPNs), `plex.direct` (at home by design), names no registry has and the routers' own (`.lan`, `fritz.box`): the owner may use the router as upstream without having named a local domain. Not seen: the home's own public IPv6.
- Upstreams by IP only: resolving their names would need the DNS they provide. Blocklist downloads resolve through homeguard itself, unfiltered: the host's resolver is often homeguard, and a list blocking its own host would never get its fix.
- Upstreams live in the database, the env seeds the first start only (owner's decision). DNSSEC state is shown, not enforced.
- Redirect check is a command on a LAN device: the host's own packets skip the LAN rule, Chromium blocks port 53 for WebRTC.
- Testing against a public upstream: a home firewall may redirect port 53 to its own filter. An allowed name answered 0.0.0.0 with a TTL other than 10 is that filter's work, not ours.
- "Online but not asking" tells something only on the gateway: elsewhere the neighbour table holds just who talks to the host. Never a push, a signal or "Detection is limited": printers and switches never ask, rightly.
- Online is by the last sign of life, not by the table's entry: Linux keeps stale ones for ever, FreeBSD an IPv6 one for a day. Only interfaces somebody asks from count, else the provider's side and containers show up.
- Update check never installs by itself, never notifies: a release that does not start leaves the whole home without DNS, and a push is for threats. On by default (owner's decision), GitHub sees the address once a day. "Check now" asks with the check off too: a click is the consent, off means never unasked.
- "Update now", OPNsense package only, on a click (owner's decision): installs the whole package, never the binary alone, else pkg's records and the GUI's files drift. Old package and a copy of the database are fetched before: without homeguard the router resolves nothing, and a migration may leave a database the old release cannot read. Checksum comes from the same GitHub account: finds a broken download, not a hijacked release. Script runs detached, not through configd: post-install may restart that.
- On OPNsense it runs as root: FreeBSD lets only root bind below 1024 (owner's decision, as is usual there); the container stays unprivileged.
- FreeBSD never ran in CI: no runner action above the star bar. The package is checked on the box, `docs/opnsense.md`.
- Simulator is not a home network: one upstream that answers at once and never fails, no CNAME, no DNSSEC, invented names but for the search providers', two of encrypted DNS, one of a service and one of a VPN; no model, registry lookups and address details off, so signals stay unrated and it never says "No anomalies detected"; MACs are static neighbour entries, not ARP, so a freeze never lapses for want of one. Green there says nothing about those. Its namespace tests skip where a runner forbids unprivileged user namespaces.

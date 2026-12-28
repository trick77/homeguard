# Homeguard

Filtering DNS proxy for a home network. Go backend (`backend/`), React UI (`ui/`) embedded in the binary, one image.

## Rules

- Commit subjects + PR titles: Go style `area: what` (`dnsproxy: …`, `filter: …`, `ui: …`, `repo: …`), gated by ship; release notes list them by area.
- Fresh clone: `make hooks` before the first push (no Makefile: `go run github.com/trick77/ship@master hooks`; check, conform and init install it too); without the pre-push hook a push skips the gate.
- Env vars: `BACKEND_*`, never the project name.
- No README on purpose.
- Database: read `docs/schema.md` first (generated from the migrations and every `model.go`; its header has the command).
- Never name comparable software (other DNS filters) in code, docs, UI or commits. Resolvers, blocklists and routers may be named.
- Every API route but `auth/*` and the probes sits behind the sign-in (`authn.Guard`); a new route goes inside it.

## Why it is this way

- Two classes, never mixed: ads block silently, never notify; a threat opens an incident, notifies and, when a list knows it, blocks. A notification for an ad would train the owner to ignore them.
- Behaviour signal = "suspicious", never red: red is for threats. A single one never notifies at once, it waits for the digest; except on a freshly registered domain (owner's decision).
- Learning phase files what it sees as normal for the device: one that arrives infected stays unnoticed for that behaviour. Accepted, the alternative floods on day one.
- "New destination" counts only for quiet devices: a laptop asks for dozens of new domains a day.
- RDAP only for domains that already raised a signal: the registry sees the name.
- Address details only for an opened incident's addresses and on a click: the gateway sees the address, quota is 1000 a month.
- Address details only show: never open, raise or notify anything, never reach the model. Red there without an incident is the owner's decision.
- No catalogue list is on by itself: the owner switches them on.
- Query log never slows DNS: buffer, then drop and count. Incidents do not depend on it: a dropped log entry never loses an incident.
- "No anomalies detected." never while detection is blind (no threat list, list never loaded, entries dropped): then "Detection is limited."
- Model is not optional, no switch: without it, failing or over budget, DNS and signals go on unrated and it is "Detection is limited."
- Model only damps, only `new_destination` and `beacon`, never on a young domain: names are the attacker's text, one could talk itself harmless. Never opens or raises anything, never makes a figure: text with a digit is dropped.
- Every choice is spelled out in the prompt, in the schema's enum alone models mix them up. Names go in as JSON data only.
- Model never on the query path. A signal waits at most 2 minutes for its verdict, then it counts; a late verdict only shows.
- Verdicts through chat with a schema, not llmwire's `Decide` (owner's decision).
- Channel URLs hold credentials: AES-GCM in the database, key from `BACKEND_SECRET_KEY`, never in an API answer or log line.
- Channel URLs leave the system only encrypted, in the backup: a restore under another key skips them.
- Device = its MAC where the neighbour table is visible (native Linux, host network), else its IP. In the default compose the container sees only the bridge.
- Threat lists are never per policy: detection stays the same for every device, "Detection is limited." stays a statement about the whole network.
- A policy ("profile" in the UI) hangs on the device's MAC, else its IP: a new random MAC, or a new IP where the neighbour table is not visible, is a new device in the default policy. So the default is the strict one.
- `device.policy_id` NULL = default policy, never 1 written: a deleted policy's devices fall back to it by themselves.
- Stored names (database file, cookie, setting keys) never carry the product's name: a rename would lose data and sessions.
- List ids are never given twice: query log and incidents keep a deleted list's id, the next list would inherit its history.
- Container listens on 5353, published as 53 (`DNS_PORT`): no capability needed.
- Upstreams by IP only: resolving their names would need the DNS they provide. Blocklist downloads resolve through homeguard itself for the same reason, the host's resolver is often homeguard; unfiltered, or a list blocking its own host never gets its fix.
- Upstreams live in the database, the env seeds the first start only (owner's decision). DNSSEC state is shown, not enforced: the upstream validates. Two signs, so a repaired test zone never reads as "does not validate".
- Testing against a public upstream: a home firewall may redirect port 53 to its own filter. An allowed name answered 0.0.0.0 with a TTL other than 10 is that filter's work, not ours.
- A failed list download keeps the last good copy, on disk too: stale protection beats none. Before the very first download nothing is blocked, names still resolve.
- Blocked = 0.0.0.0 / ::, not NXDOMAIN: clients give up at once instead of trying their next resolver or search domain.
- A pause lets everything through but still reports: a threat hit opens its incident and notifies, saying it was not blocked. What a list would have blocked stays out of the device profile.
- An allow list counts against ads lists only, never a threat list: a third party must not unlock a threat, the owner's own allow domains do.
- Rate limit per address, not per subnet: a home shares one /24. Burst = 3x the rate: a page with 30 hosts asks 60 questions at once.
- A rewrite answers every type of its name, the others empty: a browser would fetch the real address through the HTTPS record. Beats every list, like an own allow domain. A name target is resolved in one step without rewrites: no loops.
- Stale answers (optimistic cache) still pass the filter and the CNAME check: a name blocked meanwhile never comes from the cache.
- On OPNsense it runs as root: FreeBSD lets only root bind below 1024 (owner's decision, as is usual there); the container stays unprivileged.
- FreeBSD never ran in CI: no runner action above the star bar. The package is checked on the box, `docs/opnsense.md`.

# Homeguard

Filtering DNS proxy for a home network. Go backend (`backend/`), React UI (`ui/`) embedded in the binary, one image.

## Rules

- Commit subjects + PR titles: Go style `area: what` (`dnsproxy: …`, `filter: …`, `ui: …`, `repo: …`), gated by ship; release notes list them by area.
- Fresh clone: `make hooks` before the first push (no Makefile: `go run github.com/trick77/ship@master hooks`; check, conform and init install it too); without the pre-push hook a push skips the gate.
- Env vars: `BACKEND_*`, never the project name.
- No README on purpose.
- Never name other products (resolvers, blocklists, routers, comparable software) in code, docs, UI or commits; what the build needs is the exception. Hence no default upstream and no default blocklist.
- UI has no sign-in: the API serves counters and list state only. Anything that says who asked for what (query log, clients) or changes settings needs kit/auth first.

## Why it is this way

- Container listens on 5353, published as 53: no capability needed.
- Upstreams by IP only: resolving their names would need the DNS they provide. Blocklist downloads resolve through homeguard itself for the same reason, the host's resolver is often homeguard; unfiltered, or a list blocking its own host never gets its fix.
- Testing against a public upstream: a home firewall may redirect port 53 to its own filter. An allowed name answered 0.0.0.0 with a TTL other than 10 is that filter's work, not ours.
- A failed list download keeps the last good copy, on disk too: stale protection beats none. Before the very first download nothing is blocked, names still resolve.
- Blocked = 0.0.0.0 / ::, not NXDOMAIN: clients give up at once instead of trying their next resolver or search domain.

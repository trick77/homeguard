-- All timestamps are unix milliseconds.

CREATE TABLE setting (
    key   TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

-- The resolvers queries are forwarded to, asked in the order of position. address is the full spelling; the path of an
-- https:// one may hold an account's key, so it never goes to a log or an API answer in full.
CREATE TABLE upstream (
    id       INTEGER PRIMARY KEY,
    position INTEGER NOT NULL,
    address  TEXT    NOT NULL UNIQUE
) STRICT;

-- The owner's own answers. domain is a name or *.name (all below it, not the name itself), answer an IPv4 or IPv6
-- address or a name.
CREATE TABLE rewrite (
    id     INTEGER PRIMARY KEY,
    domain TEXT    NOT NULL,
    answer TEXT    NOT NULL,
    UNIQUE (domain, answer)
) STRICT;

-- The domain lists. catalog_id is NULL for a list the user added. name is '' for none, the UI then derives one. content
-- is a pasted list, which has no URL and is never downloaded. The highest id ever given is in setting (last_list_id).
CREATE TABLE list (
    id             INTEGER PRIMARY KEY,
    catalog_id     TEXT    UNIQUE,
    name           TEXT    NOT NULL DEFAULT '',
    url            TEXT    UNIQUE,
    content        TEXT,
    class          TEXT    NOT NULL CHECK (class IN ('ads', 'threat', 'allow')),
    enabled        INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    rules          INTEGER NOT NULL DEFAULT 0,
    updated_at     INTEGER,
    error          TEXT    NOT NULL DEFAULT '',
    stale_notified INTEGER NOT NULL DEFAULT 0 CHECK (stale_notified IN (0, 1)),
    CHECK ((url IS NULL) <> (content IS NULL))
) STRICT;

-- Policies: what is blocked can differ between devices.
-- Row 1 is the default policy, recognised by its id, never by its name. AUTOINCREMENT: the id of a deleted policy is
-- never given again, whoever still holds it in memory must not end up in the next one. paused_until is NULL for not
-- paused, a pause that has passed may stay in it. youtube is a setting of its own, not part of safe_search: '' leaves
-- YouTube as it is, the others are the levels of its restricted mode.
CREATE TABLE policy (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL UNIQUE,
    paused_until INTEGER,
    safe_search  INTEGER NOT NULL DEFAULT 0 CHECK (safe_search IN (0, 1)),
    youtube      TEXT    NOT NULL DEFAULT '' CHECK (youtube IN ('', 'moderate', 'strict'))
) STRICT;
INSERT INTO policy (id, name, paused_until) VALUES (1, 'Default', NULL);

-- The lists of class ads and allow a policy uses; a threat list counts for every policy and is never in here.
-- list.enabled is the switch of a threat list; for the others it says that at least one policy uses them, and is
-- written together with this table.
CREATE TABLE policy_list (
    policy_id INTEGER NOT NULL REFERENCES policy (id) ON DELETE CASCADE,
    list_id   INTEGER NOT NULL REFERENCES list (id) ON DELETE CASCADE,
    PRIMARY KEY (policy_id, list_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX policy_list_list ON policy_list (list_id);

-- The user's own rules, over every list. policy_id is NULL for every policy. The index is on an expression: to a plain
-- one every NULL is different.
CREATE TABLE rule (
    policy_id INTEGER REFERENCES policy (id) ON DELETE CASCADE,
    domain    TEXT    NOT NULL,
    action    TEXT    NOT NULL CHECK (action IN ('allow', 'block'))
) STRICT;
CREATE UNIQUE INDEX rule_domain ON rule (coalesce(policy_id, 0), domain);

CREATE TABLE device (
    id                     INTEGER PRIMARY KEY,
    -- Only the MAC the device was last seen under, for its vendor and for display: device_mac holds the truth about who
    -- has a MAC. NULL while only an address is known.
    mac                    TEXT    UNIQUE,
    name                   TEXT    NOT NULL DEFAULT '',
    name_checked_at        INTEGER,
    first_seen             INTEGER NOT NULL,
    last_seen              INTEGER NOT NULL,
    queries                INTEGER NOT NULL DEFAULT 0,
    blocked                INTEGER NOT NULL DEFAULT 0,
    muted_until            INTEGER,
    -- NULL while the device is still learning.
    learned_at             INTEGER,
    active_days            INTEGER NOT NULL DEFAULT 0,
    -- A local date as yyyymmdd.
    last_active_day        INTEGER,
    -- The model's guess, '' while there is none.
    kind                   TEXT    NOT NULL DEFAULT ''
        CHECK (kind IN ('', 'phone', 'tablet', 'computer', 'tv', 'speaker', 'camera', 'console', 'printer', 'appliance',
            'network', 'wearable', 'server', 'other')),
    kind_at                INTEGER,
    -- NULL is the only spelling of the default policy, 1 is never written: so the devices of a deleted policy fall back
    -- to it by themselves. Read it as coalesce(policy_id, 1).
    policy_id              INTEGER REFERENCES policy (id) ON DELETE SET NULL,
    -- 1: the owner chose the name, no reverse lookup overwrites it.
    name_owner             INTEGER NOT NULL DEFAULT 0 CHECK (name_owner IN (0, 1)),
    -- The device this one probably is, a suggestion to the owner.
    same_as                INTEGER REFERENCES device (id) ON DELETE SET NULL,
    -- 1: the owner said it is a different device. Never suggested again, never merged by itself.
    same_as_off            INTEGER NOT NULL DEFAULT 0 CHECK (same_as_off IN (0, 1)),
    -- When a notification about a listed threat last went out for the device, NULL for never.
    threat_notified_at     INTEGER,
    -- 1: that notification named a hit a pause let through.
    threat_notified_passed INTEGER NOT NULL DEFAULT 0 CHECK (threat_notified_passed IN (0, 1))
) STRICT;

CREATE TABLE device_addr (
    ip        TEXT    NOT NULL PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    last_seen INTEGER NOT NULL
) STRICT;
CREATE INDEX device_addr_device ON device_addr (device_id);

-- The truth about who has a MAC. A device can have several: a private address changes, the device stays. joined says how
-- the MAC came to the device: 'seen' by itself, 'name' by a merge that its name led to, 'owner' by a merge the owner
-- asked for. 0 in first_seen and last_seen is never, for one restored from a backup.
CREATE TABLE device_mac (
    mac        TEXT    NOT NULL PRIMARY KEY,
    device_id  INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    joined     TEXT    NOT NULL CHECK (joined IN ('seen', 'name', 'owner'))
) STRICT;
CREATE INDEX device_mac_device ON device_mac (device_id);

-- The names a device reports about itself, as keys to compare by. A set, not one name: a device can report several. Two
-- devices may claim the same, that is what a merge is decided on. source says who told it, the reverse lookup or the
-- device itself: an answer replaces what the same source said before, and leaves the other's alone.
CREATE TABLE device_claim (
    device_id INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    source    TEXT    NOT NULL CHECK (source IN ('ptr', 'announced')),
    claim     TEXT    NOT NULL,
    seen_at   INTEGER NOT NULL,
    PRIMARY KEY (device_id, source, claim)
) STRICT, WITHOUT ROWID;
CREATE INDEX device_claim_claim ON device_claim (claim);

-- A device's profile: the registrable domains it asks for.
CREATE TABLE device_domain (
    device_id  INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    domain     TEXT    NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    queries    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, domain)
) STRICT;
CREATE INDEX device_domain_domain ON device_domain (domain);
CREATE INDEX device_domain_last_seen ON device_domain (last_seen);

-- The query log. A deleted device's queries stay without it: device ids are reused, a kept one would hand them to the
-- next device. list_id has no foreign key: a deleted list keeps its history.
-- note, '' for none. paused: a rule would have blocked it, but blocking was paused. rewritten: answered from a rewrite.
-- safesearch: Safe Search made the answer.
-- result and note have no CHECK: SQLite cannot alter one, so a new value would rebuild the largest table at startup,
-- before DNS listens. The log's single writer uses the constants in model.go.
CREATE TABLE query (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    device_id   INTEGER REFERENCES device (id) ON DELETE SET NULL,
    client_ip   TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    qtype       INTEGER NOT NULL,
    result      TEXT    NOT NULL,
    cached      INTEGER NOT NULL CHECK (cached IN (0, 1)),
    rcode       INTEGER NOT NULL,
    list_id     INTEGER,
    rule        TEXT    NOT NULL DEFAULT '',
    answer_ip   TEXT    NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL,
    note        TEXT    NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX query_ts ON query (ts);
CREATE INDEX query_device ON query (device_id, id);
CREATE INDEX query_blocked ON query (result, id) WHERE result <> 'allowed';

-- Counters per hour (its start), which outlive the query log.
CREATE TABLE query_hour (
    hour   INTEGER NOT NULL,
    result TEXT    NOT NULL CHECK (result IN ('allowed', 'ad_blocked', 'threat_blocked')),
    cached INTEGER NOT NULL CHECK (cached IN (0, 1)),
    count  INTEGER NOT NULL,
    PRIMARY KEY (hour, result, cached)
) STRICT, WITHOUT ROWID;

-- More counters per hour (its start, unix ms, as in query_hour), which outlive the query log. What key holds depends on
-- the kind, see the Stat constants in model.go. A blocked_* key is a list's id without a foreign key, as in query. The
-- primary key begins with the kind: most rows are names, and who wants another kind's hours must not walk them.
CREATE TABLE stat_hour (
    hour  INTEGER NOT NULL,
    kind  TEXT    NOT NULL CHECK (kind IN ('qtype', 'rcode', 'time_cache', 'time_upstream', 'blocked_ads',
        'blocked_threats', 'name', 'upstream_queries', 'upstream_failed', 'upstream_time', 'limited')),
    key   TEXT    NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (kind, hour, key)
) STRICT, WITHOUT ROWID;

-- One device asking for one blocked indicator: at most one open at a time, a repeat counts on it. list_id has no
-- foreign key, as in query.
-- A behaviour incident names no domain, its indicator is always 'behaviour': incident_open then allows one open per
-- device. The signals behind it point to it.
CREATE TABLE incident (
    id              INTEGER PRIMARY KEY,
    device_id       INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    indicator       TEXT    NOT NULL,
    list_id         INTEGER,
    class           TEXT    NOT NULL CHECK (class IN ('ads', 'threat')),
    state           TEXT    NOT NULL CHECK (state IN ('open', 'resolved')),
    count           INTEGER NOT NULL,
    first_seen      INTEGER NOT NULL,
    last_seen       INTEGER NOT NULL,
    notified_at     INTEGER,
    resolved_at     INTEGER,
    kind            TEXT    NOT NULL DEFAULT 'list' CHECK (kind IN ('list', 'behaviour')),
    -- What a behaviour incident could mean, in the model's words. NULL while it has written nothing.
    explanation     TEXT,
    -- When a hit last got through a pause, NULL for never.
    passed_at       INTEGER,
    -- 1: the last notification said "not blocked"; one that said "blocked" must not silence the first hit that passes.
    notified_passed INTEGER NOT NULL DEFAULT 0 CHECK (notified_passed IN (0, 1)),
    -- 1: a notification for it waits for the device's window.
    held            INTEGER NOT NULL DEFAULT 0 CHECK (held IN (0, 1)),
    -- The incident whose deliveries, those created at notified_at, told of this one too: one message about several. NULL
    -- when its own did, or none. A foreign key, as the id of a deleted incident is given out again.
    notified_with   INTEGER REFERENCES incident (id) ON DELETE SET NULL
) STRICT;
CREATE UNIQUE INDEX incident_open ON incident (device_id, indicator) WHERE state = 'open';
CREATE INDEX incident_state ON incident (state);

-- One thing that stood out on one device: at most one open at a time, a repeat counts on it. subject is the registrable
-- domain, '' for an nx_burst; detail is JSON.
-- verdict is NULL while the model has not rated the signal. counted_at is NULL while the signal still waits for its
-- verdict, or with a harmless one for its domain's registration date: until then it neither escalates nor shows in a
-- digest. A damped signal stays open but never counts.
CREATE TABLE signal (
    id          INTEGER PRIMARY KEY,
    device_id   INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL
        CHECK (kind IN ('new_destination', 'beacon', 'nx_burst', 'lookup_data', 'young_destination')),
    subject     TEXT    NOT NULL DEFAULT '',
    detail      TEXT    NOT NULL DEFAULT '{}',
    state       TEXT    NOT NULL CHECK (state IN ('open', 'dismissed', 'normal', 'escalated', 'expired')),
    count       INTEGER NOT NULL DEFAULT 1,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    digested_at INTEGER,
    closed_at   INTEGER,
    incident_id INTEGER REFERENCES incident (id) ON DELETE SET NULL,
    verdict     TEXT    CHECK (verdict IN ('likely_harmless', 'unclear', 'likely_malicious')),
    verdict_at  INTEGER,
    counted_at  INTEGER,
    damped      INTEGER NOT NULL DEFAULT 0 CHECK (damped IN (0, 1))
) STRICT;
CREATE UNIQUE INDEX signal_open ON signal (device_id, kind, subject) WHERE state = 'open';
CREATE INDEX signal_state ON signal (state, last_seen);
CREATE INDEX signal_incident ON signal (incident_id);

-- What raises no signal on a device: learned from its behaviour, or declared normal by the owner.
CREATE TABLE normal (
    id         INTEGER PRIMARY KEY,
    device_id  INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL
        CHECK (kind IN ('new_destination', 'beacon', 'nx_burst', 'lookup_data', 'young_destination')),
    subject    TEXT    NOT NULL DEFAULT '',
    source     TEXT    NOT NULL CHECK (source IN ('learned', 'owner')),
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    UNIQUE (device_id, kind, subject)
) STRICT;

-- Registration dates already looked up. registered_at is NULL when unknown. failures counts the failed lookups in a
-- row: they set how long to wait before the next one.
CREATE TABLE domain_age (
    domain        TEXT    NOT NULL PRIMARY KEY,
    registered_at INTEGER,
    checked_at    INTEGER NOT NULL,
    error         TEXT    NOT NULL DEFAULT '',
    failures      INTEGER NOT NULL DEFAULT 0
) STRICT;

-- What the address gateway said about a public answer address, for display only. addr is written as query.answer_ip is:
-- IPv4 unmapped, IPv6 in its short form. checked_at is when the gateway was asked. routed: it knows a network (AS) for
-- the address; one it knows none for is stored too, asking again would cost again. Texts are '' and numbers 0 for
-- unknown.
CREATE TABLE addr_info (
    addr            TEXT    NOT NULL PRIMARY KEY,
    checked_at      INTEGER NOT NULL,
    routed          INTEGER NOT NULL CHECK (routed IN (0, 1)),
    asn             INTEGER NOT NULL DEFAULT 0,
    organization    TEXT    NOT NULL DEFAULT '',
    as_country      TEXT    NOT NULL DEFAULT '',
    category        TEXT    NOT NULL DEFAULT '',
    network_role    TEXT    NOT NULL DEFAULT '',
    prefix          TEXT    NOT NULL DEFAULT '',
    prefix_country  TEXT    NOT NULL DEFAULT '',
    ip_class        TEXT    NOT NULL DEFAULT '',
    hostname        TEXT    NOT NULL DEFAULT '',
    threat          TEXT    NOT NULL CHECK (threat IN ('clean', 'suspicious', 'malicious', 'unknown')),
    feed_count      INTEGER NOT NULL DEFAULT 0,
    reputation      TEXT    NOT NULL DEFAULT '' CHECK (reputation IN ('', 'pristine', 'good', 'fair', 'shady', 'poor',
        'dirty', 'evil')),
    flagged_percent REAL    NOT NULL DEFAULT 0
) STRICT;

-- The model's verdicts, kept so that the same signal on the same kind of device is not rated twice. kind and subject
-- are the signal's, device_kind is '' for a device of unknown kind.
CREATE TABLE verdict (
    kind        TEXT    NOT NULL,
    subject     TEXT    NOT NULL,
    device_kind TEXT    NOT NULL,
    verdict     TEXT    NOT NULL CHECK (verdict IN ('likely_harmless', 'unclear', 'likely_malicious')),
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (kind, subject, device_kind)
) STRICT;

-- What the model used per day, held against the daily budget: in the database, so a restart does not refill it. day is
-- a local date as yyyymmdd.
CREATE TABLE model_usage (
    day    INTEGER PRIMARY KEY,
    calls  INTEGER NOT NULL DEFAULT 0,
    tokens INTEGER NOT NULL DEFAULT 0
) STRICT;

-- The weekly summaries. week is the local date of its Monday as yyyymmdd; facts is JSON, counted here and never by the
-- model; text is the model's paragraph, '' without one.
CREATE TABLE summary (
    week       INTEGER PRIMARY KEY,
    facts      TEXT    NOT NULL,
    text       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
) STRICT;

-- Where notifications go. url_enc is the target URL encrypted: it holds the service's credentials.
CREATE TABLE channel (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    url_enc     BLOB    NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    last_result TEXT    NOT NULL DEFAULT '',
    last_error  TEXT    NOT NULL DEFAULT '',
    last_at     INTEGER
) STRICT;

-- One notification to one channel, retried at next_at while pending. incident_id is NULL for a stale list's and a
-- digest's.
CREATE TABLE delivery (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER REFERENCES incident (id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL CHECK (kind IN ('incident', 'stale_list', 'digest')),
    channel_id  INTEGER NOT NULL REFERENCES channel (id) ON DELETE CASCADE,
    title       TEXT    NOT NULL,
    body        TEXT    NOT NULL,
    state       TEXT    NOT NULL CHECK (state IN ('pending', 'sent', 'failed')),
    attempts    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    next_at     INTEGER NOT NULL,
    sent_at     INTEGER,
    error       TEXT    NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX delivery_due ON delivery (state, next_at);

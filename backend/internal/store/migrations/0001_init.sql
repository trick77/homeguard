-- All timestamps are unix milliseconds.

CREATE TABLE setting (
    key   TEXT NOT NULL PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

-- The blocklists. catalog_id is NULL for a list the user added by its URL.
CREATE TABLE list (
    id             INTEGER PRIMARY KEY,
    catalog_id     TEXT    UNIQUE,
    url            TEXT    NOT NULL UNIQUE,
    class          TEXT    NOT NULL CHECK (class IN ('ads', 'threat')),
    enabled        INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    rules          INTEGER NOT NULL DEFAULT 0,
    updated_at     INTEGER,
    error          TEXT    NOT NULL DEFAULT '',
    stale_notified INTEGER NOT NULL DEFAULT 0 CHECK (stale_notified IN (0, 1))
) STRICT;

-- The user's own rules, over every list.
CREATE TABLE rule (
    domain TEXT NOT NULL PRIMARY KEY,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block'))
) STRICT;

-- mac is NULL while only an address is known.
CREATE TABLE device (
    id              INTEGER PRIMARY KEY,
    mac             TEXT    UNIQUE,
    name            TEXT    NOT NULL DEFAULT '',
    name_checked_at INTEGER,
    first_seen      INTEGER NOT NULL,
    last_seen       INTEGER NOT NULL,
    queries         INTEGER NOT NULL DEFAULT 0,
    blocked         INTEGER NOT NULL DEFAULT 0,
    muted_until     INTEGER
) STRICT;

CREATE TABLE device_addr (
    ip        TEXT    NOT NULL PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    last_seen INTEGER NOT NULL
) STRICT;
CREATE INDEX device_addr_device ON device_addr (device_id);

-- The query log. A deleted device's queries stay without it: device ids are reused, a kept one would hand them to the
-- next device. list_id has no foreign key: a deleted list keeps its history.
CREATE TABLE query (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    device_id   INTEGER REFERENCES device (id) ON DELETE SET NULL,
    client_ip   TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    qtype       INTEGER NOT NULL,
    result      TEXT    NOT NULL CHECK (result IN ('allowed', 'ad_blocked', 'threat_blocked')),
    cached      INTEGER NOT NULL CHECK (cached IN (0, 1)),
    rcode       INTEGER NOT NULL,
    list_id     INTEGER,
    rule        TEXT    NOT NULL DEFAULT '',
    answer_ip   TEXT    NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX query_ts ON query (ts);
CREATE INDEX query_device_ts ON query (device_id, ts);

-- Counters per hour (its start), which outlive the query log.
CREATE TABLE query_hour (
    hour   INTEGER NOT NULL,
    result TEXT    NOT NULL CHECK (result IN ('allowed', 'ad_blocked', 'threat_blocked')),
    cached INTEGER NOT NULL CHECK (cached IN (0, 1)),
    count  INTEGER NOT NULL,
    PRIMARY KEY (hour, result, cached)
) STRICT, WITHOUT ROWID;

-- One device asking for one blocked indicator: at most one open at a time, a repeat counts on it. list_id has no
-- foreign key, as in query.
CREATE TABLE incident (
    id          INTEGER PRIMARY KEY,
    device_id   INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    indicator   TEXT    NOT NULL,
    list_id     INTEGER,
    class       TEXT    NOT NULL CHECK (class IN ('ads', 'threat')),
    state       TEXT    NOT NULL CHECK (state IN ('open', 'resolved')),
    count       INTEGER NOT NULL,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    notified_at INTEGER,
    resolved_at INTEGER
) STRICT;
CREATE UNIQUE INDEX incident_open ON incident (device_id, indicator) WHERE state = 'open';
CREATE INDEX incident_state ON incident (state);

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

-- One notification to one channel, retried at next_at while pending. incident_id is NULL for a stale list's.
CREATE TABLE delivery (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER REFERENCES incident (id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL CHECK (kind IN ('incident', 'stale_list')),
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

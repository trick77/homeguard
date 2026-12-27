-- Behaviour detection: what each device usually does, and what stood out from it.

-- learned_at is NULL while the device is still learning. last_active_day is a local date as yyyymmdd.
ALTER TABLE device ADD COLUMN learned_at INTEGER;
ALTER TABLE device ADD COLUMN active_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE device ADD COLUMN last_active_day INTEGER;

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

-- A behaviour incident names no domain, its indicator is always 'behaviour': incident_open then allows one open per
-- device. The signals behind it point to it.
ALTER TABLE incident ADD COLUMN kind TEXT NOT NULL DEFAULT 'list' CHECK (kind IN ('list', 'behaviour'));

-- One thing that stood out on one device: at most one open at a time, a repeat counts on it. subject is the registrable
-- domain, '' for an nx_burst; detail is JSON.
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
    incident_id INTEGER REFERENCES incident (id) ON DELETE SET NULL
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

-- Registration dates already looked up. registered_at is NULL when unknown.
CREATE TABLE domain_age (
    domain        TEXT    NOT NULL PRIMARY KEY,
    registered_at INTEGER,
    checked_at    INTEGER NOT NULL,
    error         TEXT    NOT NULL DEFAULT ''
) STRICT;

-- delivery.kind gains 'digest'. SQLite cannot alter a CHECK, so the table is rebuilt; nothing references it.
-- incident_id is NULL for a stale list's and a digest's.
CREATE TABLE delivery_new (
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
INSERT INTO delivery_new
    (id, incident_id, kind, channel_id, title, body, state, attempts, created_at, next_at, sent_at, error)
SELECT id, incident_id, kind, channel_id, title, body, state, attempts, created_at, next_at, sent_at, error
FROM delivery;
DROP TABLE delivery;
ALTER TABLE delivery_new RENAME TO delivery;
CREATE INDEX delivery_due ON delivery (state, next_at);

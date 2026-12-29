-- Decoy names, lookups from before a list knew the name, frozen devices, and devices that ask another resolver.
-- query.note gains decoy: the name is a decoy; frozen: outside the snapshot of a frozen device; bypass: the policy's
-- keep_dns refused it.

-- The owner's decoy names: nothing should ever ask for one. Each stands for the name and everything below it.
CREATE TABLE decoy (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
) STRICT;

-- origin is '' for a live hit on a list. decoy: one of the owner's decoy names was asked for. lookback: the name was
-- asked for before a list knew it, asked_at is when last. No rebuild: delivery, signal and incident reference incident.
ALTER TABLE incident ADD COLUMN origin TEXT NOT NULL DEFAULT '' CHECK (origin IN ('', 'decoy', 'lookback'));
ALTER TABLE incident ADD COLUMN asked_at INTEGER;

-- frozen_at is NULL while the device is not frozen.
ALTER TABLE device ADD COLUMN frozen_at INTEGER;

-- What a frozen device may still ask for: registrable domains, each with everything below it. snapshot: in its profile
-- when it was frozen. owner: added by the owner.
CREATE TABLE frozen_domain (
    device_id INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    domain    TEXT    NOT NULL,
    source    TEXT    NOT NULL CHECK (source IN ('snapshot', 'owner')),
    added_at  INTEGER NOT NULL,
    PRIMARY KEY (device_id, domain)
) STRICT;

-- keep_dns refuses the names of public encrypted resolvers and relays.
ALTER TABLE policy ADD COLUMN keep_dns INTEGER NOT NULL DEFAULT 0 CHECK (keep_dns IN (0, 1));

-- signal and normal gain the kinds 'frozen' and 'bypass'. SQLite cannot alter a CHECK, so the tables are rebuilt;
-- nothing references them.
-- One thing that stood out on one device: at most one open at a time, a repeat counts on it. subject is the registrable
-- domain, '' for an nx_burst, the provider's id for a bypass; detail is JSON.
-- verdict is NULL while the model has not rated the signal. counted_at is NULL while the signal still waits for its
-- verdict, or with a harmless one for its domain's registration date: until then it neither escalates nor shows in a
-- digest. A damped signal stays open but never counts.
CREATE TABLE signal_new (
    id          INTEGER PRIMARY KEY,
    device_id   INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL
        CHECK (kind IN ('new_destination', 'beacon', 'nx_burst', 'lookup_data', 'young_destination', 'frozen',
            'bypass')),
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
INSERT INTO signal_new (id, device_id, kind, subject, detail, state, count, first_seen, last_seen, digested_at,
    closed_at, incident_id, verdict, verdict_at, counted_at, damped)
SELECT id, device_id, kind, subject, detail, state, count, first_seen, last_seen, digested_at, closed_at, incident_id,
    verdict, verdict_at, counted_at, damped
FROM signal;
DROP TABLE signal;
ALTER TABLE signal_new RENAME TO signal;
CREATE UNIQUE INDEX signal_open ON signal (device_id, kind, subject) WHERE state = 'open';
CREATE INDEX signal_state ON signal (state, last_seen);
CREATE INDEX signal_incident ON signal (incident_id);

-- What raises no signal on a device: learned from its behaviour, or declared normal by the owner.
CREATE TABLE normal_new (
    id         INTEGER PRIMARY KEY,
    device_id  INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL
        CHECK (kind IN ('new_destination', 'beacon', 'nx_burst', 'lookup_data', 'young_destination', 'frozen',
            'bypass')),
    subject    TEXT    NOT NULL DEFAULT '',
    source     TEXT    NOT NULL CHECK (source IN ('learned', 'owner')),
    created_at INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    UNIQUE (device_id, kind, subject)
) STRICT;
INSERT INTO normal_new (id, device_id, kind, subject, source, created_at, last_seen)
SELECT id, device_id, kind, subject, source, created_at, last_seen
FROM normal;
DROP TABLE normal;
ALTER TABLE normal_new RENAME TO normal;

-- signal and normal gain the kind 'domain_burst': the device asked for far more different domains within 10 minutes than
-- it usually does. SQLite cannot alter a CHECK, so the tables are rebuilt; nothing references them.
-- One thing that stood out on one device: at most one open at a time, a repeat counts on it. subject is the registrable
-- domain, '' for an nx_burst or a domain_burst, the provider's id for a bypass or a vpn; detail is JSON.
-- verdict is NULL while the model has not rated the signal. counted_at is NULL while the signal still waits for its
-- verdict, or with a harmless one for its domain's registration date: until then it neither escalates nor shows in a
-- digest. A damped signal stays open but never counts.
CREATE TABLE signal_new (
    id          INTEGER PRIMARY KEY,
    device_id   INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL
        CHECK (kind IN ('new_destination', 'beacon', 'nx_burst', 'lookup_data', 'young_destination', 'frozen',
            'bypass', 'vpn', 'domain_burst')),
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
            'bypass', 'vpn', 'domain_burst')),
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

-- What a device usually does: the most different domains it asked for within 10 minutes, for each hour it was active.
CREATE TABLE device_peak (
    device_id INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    hour      INTEGER NOT NULL,   -- its start, unix ms
    domains   INTEGER NOT NULL,
    PRIMARY KEY (device_id, hour)
) STRICT, WITHOUT ROWID;
CREATE INDEX device_peak_hour ON device_peak (hour);

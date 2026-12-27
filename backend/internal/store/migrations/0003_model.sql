-- The model: its verdict on each signal, its guess at what a device is, and the texts it writes.

-- verdict is NULL while the model has not rated the signal. counted_at is NULL while the signal still waits for its
-- verdict: until then it neither escalates nor shows in a digest. A damped signal stays open but never counts.
ALTER TABLE signal ADD COLUMN verdict TEXT CHECK (verdict IN ('likely_harmless', 'unclear', 'likely_malicious'));
ALTER TABLE signal ADD COLUMN verdict_at INTEGER;
ALTER TABLE signal ADD COLUMN counted_at INTEGER;
ALTER TABLE signal ADD COLUMN damped INTEGER NOT NULL DEFAULT 0 CHECK (damped IN (0, 1));
-- The signals from before the model counted at once.
UPDATE signal SET counted_at = first_seen;

-- kind is the model's guess, '' while there is none.
ALTER TABLE device ADD COLUMN kind TEXT NOT NULL DEFAULT ''
    CHECK (kind IN ('', 'phone', 'tablet', 'computer', 'tv', 'speaker', 'camera', 'console', 'printer', 'appliance',
        'network', 'wearable', 'server', 'other'));
ALTER TABLE device ADD COLUMN kind_at INTEGER;

-- What a behaviour incident could mean, in the model's words. NULL while it has written nothing.
ALTER TABLE incident ADD COLUMN explanation TEXT;

-- Failed lookups in a row: they set how long to wait before the next one.
ALTER TABLE domain_age ADD COLUMN failures INTEGER NOT NULL DEFAULT 0;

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

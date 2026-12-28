-- Safe Search, per policy.

-- youtube is a setting of its own, not part of safe_search: '' leaves YouTube as it is, the others are the levels of
-- its restricted mode.
ALTER TABLE policy ADD COLUMN safe_search INTEGER NOT NULL DEFAULT 0 CHECK (safe_search IN (0, 1));
ALTER TABLE policy ADD COLUMN youtube TEXT NOT NULL DEFAULT '' CHECK (youtube IN ('', 'moderate', 'strict'));

-- query gains the note 'safesearch'. SQLite cannot alter a CHECK, so the table is rebuilt; nothing references it.
-- A deleted device's queries stay without it: device ids are reused, a kept one would hand them to the next device.
-- list_id has no foreign key: a deleted list keeps its history.
-- paused: a rule would have blocked it, but blocking was paused. rewritten: answered from a rewrite. safesearch: Safe
-- Search made the answer.
CREATE TABLE query_new (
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
    duration_ms INTEGER NOT NULL,
    note        TEXT    NOT NULL DEFAULT '' CHECK (note IN ('', 'paused', 'rewritten', 'safesearch'))
) STRICT;
INSERT INTO query_new (id, ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule, answer_ip,
    duration_ms, note)
SELECT id, ts, device_id, client_ip, name, qtype, result, cached, rcode, list_id, rule, answer_ip, duration_ms, note
FROM query;
-- The copy only counts up to the highest id still there. The old counter goes along, or the ids of deleted rows would
-- be given again; the rename below takes it to the new name.
DELETE FROM sqlite_sequence WHERE name = 'query_new';
INSERT INTO sqlite_sequence (name, seq) SELECT 'query_new', seq FROM sqlite_sequence WHERE name = 'query';
DROP TABLE query;
ALTER TABLE query_new RENAME TO query;
CREATE INDEX query_ts ON query (ts);
CREATE INDEX query_device_ts ON query (device_id, ts);

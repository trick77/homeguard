-- delivery gains the kind 'test': the message of a detection test. SQLite cannot alter a CHECK, so the table is rebuilt;
-- nothing references it.
-- One notification to one channel, retried at next_at while pending, but a test's only once. incident_id is NULL for a
-- stale list's, a digest's and a test's.
CREATE TABLE delivery_new (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER REFERENCES incident (id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL CHECK (kind IN ('incident', 'stale_list', 'digest', 'test')),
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
INSERT INTO delivery_new (id, incident_id, kind, channel_id, title, body, state, attempts, created_at, next_at, sent_at,
    error)
SELECT id, incident_id, kind, channel_id, title, body, state, attempts, created_at, next_at, sent_at, error
FROM delivery;
DROP TABLE delivery;
ALTER TABLE delivery_new RENAME TO delivery;
CREATE INDEX delivery_due ON delivery (state, next_at);

-- A query refused without being a threat has the result 'blocked', by a list, the owner's rules or any other setting. The
-- lists against ads and trackers have the class 'nuisance'. SQLite cannot alter a CHECK, so the tables with one are
-- rebuilt, but for incident.

-- The partial index query_blocked needs its condition spelled out, else this reads the whole query log.
UPDATE query SET result = 'blocked' WHERE result = 'ad_blocked' AND result <> 'allowed';

-- Counters per hour (its start), which outlive the query log.
CREATE TABLE query_hour_new (
    hour   INTEGER NOT NULL,
    result TEXT    NOT NULL CHECK (result IN ('allowed', 'blocked', 'threat_blocked')),
    cached INTEGER NOT NULL CHECK (cached IN (0, 1)),
    count  INTEGER NOT NULL,
    PRIMARY KEY (hour, result, cached)
) STRICT, WITHOUT ROWID;
INSERT INTO query_hour_new (hour, result, cached, count)
SELECT hour, CASE result WHEN 'ad_blocked' THEN 'blocked' ELSE result END, cached, count
FROM query_hour;
DROP TABLE query_hour;
ALTER TABLE query_hour_new RENAME TO query_hour;

-- Counters per 10 minutes, for the charts of 24 hours only and kept for two days; sums always come from the hourly tables.
-- allowed counts every allowed query, allowed_cached the part of them the cache answered. The primary key begins with
-- the time: whoever reads a span wants all its kinds.
CREATE TABLE stat_slot_new (
    slot  INTEGER NOT NULL,   -- start of its 10 minutes, unix ms
    kind  TEXT    NOT NULL CHECK (kind IN ('allowed', 'allowed_cached', 'blocked', 'threat_blocked',
        'time_cache', 'time_upstream', 'limited')),
    key   TEXT    NOT NULL,   -- the time class for time_*, else ''
    count INTEGER NOT NULL,
    PRIMARY KEY (slot, kind, key)
) STRICT, WITHOUT ROWID;
INSERT INTO stat_slot_new (slot, kind, key, count)
SELECT slot, CASE kind WHEN 'ad_blocked' THEN 'blocked' ELSE kind END, key, count
FROM stat_slot;
DROP TABLE stat_slot;
ALTER TABLE stat_slot_new RENAME TO stat_slot;

-- More counters per hour (its start, unix ms, as in query_hour), which outlive the query log. What key holds depends on
-- the kind, see the Stat constants in model.go. The key of blocked and blocked_threats is a list's id without a foreign
-- key, as in query. The primary key begins with the kind: most rows are names, and who wants another kind's hours must
-- not walk them.
CREATE TABLE stat_hour_new (
    hour  INTEGER NOT NULL,
    kind  TEXT    NOT NULL CHECK (kind IN ('qtype', 'rcode', 'time_cache', 'time_upstream', 'blocked',
        'blocked_threats', 'name', 'upstream_queries', 'upstream_failed', 'upstream_time', 'limited')),
    key   TEXT    NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (kind, hour, key)
) STRICT, WITHOUT ROWID;
INSERT INTO stat_hour_new (hour, kind, key, count)
SELECT hour, CASE kind WHEN 'blocked_ads' THEN 'blocked' ELSE kind END, key, count
FROM stat_hour;
DROP TABLE stat_hour;
ALTER TABLE stat_hour_new RENAME TO stat_hour;

-- policy_list and dns_route_list reference list: with foreign keys on, which a transaction cannot change, dropping list
-- deletes their rows, so they are kept aside.
CREATE TEMP TABLE policy_list_kept AS SELECT policy_id, list_id FROM policy_list;
CREATE TEMP TABLE dns_route_list_kept AS SELECT route_id, list_id FROM dns_route_list;

-- The domain lists. catalog_id is NULL for a list the user added. name is '' for none, the UI then derives one. content
-- is a pasted list, which has no URL and is never downloaded. The highest id ever given is in setting (last_list_id).
-- Only lists of the classes nuisance and allow are in policy_list; for the others enabled is their own switch.
CREATE TABLE list_new (
    id             INTEGER PRIMARY KEY,
    catalog_id     TEXT    UNIQUE,
    name           TEXT    NOT NULL DEFAULT '',
    url            TEXT    UNIQUE,
    content        TEXT,
    class          TEXT    NOT NULL CHECK (class IN ('nuisance', 'threat', 'allow', 'resolvers', 'engines')),
    enabled        INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    rules          INTEGER NOT NULL DEFAULT 0,
    updated_at     INTEGER,
    error          TEXT    NOT NULL DEFAULT '',
    stale_notified INTEGER NOT NULL DEFAULT 0 CHECK (stale_notified IN (0, 1)),
    CHECK ((url IS NULL) <> (content IS NULL))
) STRICT;
INSERT INTO list_new (id, catalog_id, name, url, content, class, enabled, rules, updated_at, error, stale_notified)
SELECT id, catalog_id, name, url, content, CASE class WHEN 'ads' THEN 'nuisance' ELSE class END, enabled, rules,
    updated_at, error, stale_notified
FROM list;
DROP TABLE list;
ALTER TABLE list_new RENAME TO list;

INSERT INTO policy_list (policy_id, list_id) SELECT policy_id, list_id FROM policy_list_kept;
DROP TABLE policy_list_kept;
INSERT INTO dns_route_list (route_id, list_id) SELECT route_id, list_id FROM dns_route_list_kept;
DROP TABLE dns_route_list_kept;

-- No rebuild: delivery, signal and incident reference incident, dropping it would delete deliveries and clear the rest.
-- So the column is replaced. It needs a default to be added; whoever writes an incident names the class.
ALTER TABLE incident ADD COLUMN class_new TEXT NOT NULL DEFAULT 'threat' CHECK (class_new IN ('nuisance', 'threat'));
UPDATE incident SET class_new = CASE class WHEN 'ads' THEN 'nuisance' ELSE class END;
ALTER TABLE incident DROP COLUMN class;
ALTER TABLE incident RENAME COLUMN class_new TO class;

-- The figures of the weekly summaries carry the same name.
UPDATE summary SET facts = replace(facts, '"adBlocked"', '"blocked"');

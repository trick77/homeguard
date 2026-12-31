-- list gains the classes 'resolvers' and 'engines': names of encrypted DNS resolvers for "DNS stays here", and search
-- engines for Safe Search. Like a threat list they are never in policy_list, enabled is their own switch. SQLite cannot
-- alter a CHECK, so the table is rebuilt. policy_list references it: with foreign keys on, which a transaction cannot
-- change, dropping list deletes its rows, so they are kept aside.
CREATE TEMP TABLE policy_list_kept AS SELECT policy_id, list_id FROM policy_list;

-- The domain lists. catalog_id is NULL for a list the user added. name is '' for none, the UI then derives one. content
-- is a pasted list, which has no URL and is never downloaded. The highest id ever given is in setting (last_list_id).
CREATE TABLE list_new (
    id             INTEGER PRIMARY KEY,
    catalog_id     TEXT    UNIQUE,
    name           TEXT    NOT NULL DEFAULT '',
    url            TEXT    UNIQUE,
    content        TEXT,
    class          TEXT    NOT NULL CHECK (class IN ('ads', 'threat', 'allow', 'resolvers', 'engines')),
    enabled        INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    rules          INTEGER NOT NULL DEFAULT 0,
    updated_at     INTEGER,
    error          TEXT    NOT NULL DEFAULT '',
    stale_notified INTEGER NOT NULL DEFAULT 0 CHECK (stale_notified IN (0, 1)),
    CHECK ((url IS NULL) <> (content IS NULL))
) STRICT;
INSERT INTO list_new (id, catalog_id, name, url, content, class, enabled, rules, updated_at, error, stale_notified)
SELECT id, catalog_id, name, url, content, class, enabled, rules, updated_at, error, stale_notified
FROM list;
DROP TABLE list;
ALTER TABLE list_new RENAME TO list;

INSERT INTO policy_list (policy_id, list_id) SELECT policy_id, list_id FROM policy_list_kept;
DROP TABLE policy_list_kept;

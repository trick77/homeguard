-- What the owner sets for DNS: lists of exceptions, pasted lists, and answers of their own.

-- list gains the class 'allow', a name and pasted content. SQLite cannot alter a CHECK, so the table is rebuilt; nothing
-- references it. The highest id ever given is in setting (last_list_id), so it survives.
-- catalog_id is NULL for a list the user added. name is '' for none, the UI then derives one. content is a pasted list,
-- which has no URL and is never downloaded.
CREATE TABLE list_new (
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
INSERT INTO list_new (id, catalog_id, url, class, enabled, rules, updated_at, error, stale_notified)
SELECT id, catalog_id, url, class, enabled, rules, updated_at, error, stale_notified
FROM list;
DROP TABLE list;
ALTER TABLE list_new RENAME TO list;

-- The owner's own answers. domain is a name or *.name (all below it, not the name itself), answer an IPv4 or IPv6
-- address or a name.
CREATE TABLE rewrite (
    id     INTEGER PRIMARY KEY,
    domain TEXT    NOT NULL,
    answer TEXT    NOT NULL,
    UNIQUE (domain, answer)
) STRICT;

-- paused: a rule would have blocked it, but blocking was paused. rewritten: answered from a rewrite.
ALTER TABLE query ADD COLUMN note TEXT NOT NULL DEFAULT '' CHECK (note IN ('', 'paused', 'rewritten'));

-- passed_at is when a hit last got through a pause, NULL for never. notified_passed: the last notification said "not
-- blocked"; one that said "blocked" must not silence the first hit that passes.
ALTER TABLE incident ADD COLUMN passed_at INTEGER;
ALTER TABLE incident ADD COLUMN notified_passed INTEGER NOT NULL DEFAULT 0 CHECK (notified_passed IN (0, 1));

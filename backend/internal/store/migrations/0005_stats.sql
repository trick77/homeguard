-- More counters per hour (its start, unix ms, as in query_hour), which outlive the query log. What key holds depends on
-- the kind, see the Stat constants in model.go. A blocked_* key is a list's id without a foreign key, as in query. The
-- primary key begins with the kind: most rows are names, and who wants another kind's hours must not walk them.
CREATE TABLE stat_hour (
    hour  INTEGER NOT NULL,
    kind  TEXT    NOT NULL CHECK (kind IN ('qtype', 'rcode', 'time_cache', 'time_upstream', 'blocked_ads',
        'blocked_threats', 'name', 'upstream_queries', 'upstream_failed', 'upstream_time', 'limited')),
    key   TEXT    NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (kind, hour, key)
) STRICT, WITHOUT ROWID;

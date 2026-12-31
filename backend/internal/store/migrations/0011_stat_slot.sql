-- Counters per 10 minutes, for the charts of 24 hours only and kept for two days; sums always come from the hourly tables.
-- allowed counts every allowed query, allowed_cached the part of them the cache answered. The primary key begins with
-- the time: whoever reads a span wants all its kinds.
CREATE TABLE stat_slot (
    slot  INTEGER NOT NULL,   -- start of its 10 minutes, unix ms
    kind  TEXT    NOT NULL CHECK (kind IN ('allowed', 'allowed_cached', 'ad_blocked', 'threat_blocked',
        'time_cache', 'time_upstream', 'limited')),
    key   TEXT    NOT NULL,   -- the time class for time_*, else ''
    count INTEGER NOT NULL,
    PRIMARY KEY (slot, kind, key)
) STRICT, WITHOUT ROWID;

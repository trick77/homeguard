-- Counters per hour for the top lists of the overview, which covers the last 24 hours: counted from the query log they
-- took a scan of the whole day. Kept for two days. Tables of their own, not kinds of stat_hour: that would rebuild it for
-- its CHECK, and its key cannot follow a device that is merged or deleted.
CREATE TABLE device_hour (
    hour      INTEGER NOT NULL,   -- its start, unix ms
    device_id INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    queries   INTEGER NOT NULL,
    blocked   INTEGER NOT NULL,   -- of queries, threats too
    PRIMARY KEY (hour, device_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX device_hour_device ON device_hour (device_id);

-- The names that were refused.
CREATE TABLE blocked_hour (
    hour   INTEGER NOT NULL,      -- its start, unix ms
    name   TEXT    NOT NULL,
    result TEXT    NOT NULL CHECK (result IN ('blocked', 'threat_blocked')),
    count  INTEGER NOT NULL,
    PRIMARY KEY (hour, name, result)
) STRICT, WITHOUT ROWID;

-- What the overview shows now, from the log. The index is named: for the grouping the planner prefers another one, and
-- reads all of the log instead of a day.
INSERT INTO device_hour (hour, device_id, queries, blocked)
SELECT ts - ts % 3600000, device_id, count(*), count(*) FILTER (WHERE result <> 'allowed')
FROM query INDEXED BY query_ts
WHERE ts >= (SELECT max(ts) - max(ts) % 3600000 - 86400000 FROM query) AND device_id IS NOT NULL
GROUP BY 1, 2;

INSERT INTO blocked_hour (hour, name, result, count)
SELECT ts - ts % 3600000, name, result, count(*)
FROM query INDEXED BY query_ts
WHERE ts >= (SELECT max(ts) - max(ts) % 3600000 - 86400000 FROM query) AND result <> 'allowed'
GROUP BY 1, 2, 3;

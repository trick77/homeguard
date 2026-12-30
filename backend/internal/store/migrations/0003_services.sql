-- Services a policy blocks, and the times it lets them through.
-- query.note gains service: the policy blocks the service the name belongs to.

-- service is an id of the list in the binary. One that a later version no longer knows blocks nothing.
CREATE TABLE policy_service (
    policy_id INTEGER NOT NULL REFERENCES policy (id) ON DELETE CASCADE,
    service   TEXT    NOT NULL,
    PRIMARY KEY (policy_id, service)
) STRICT, WITHOUT ROWID;

-- When the services of a policy are not blocked, by the server's clock. weekday is that of the start, 1 for Monday;
-- from_min and to_min are minutes of the day, one that ends before it starts ends on the next day.
CREATE TABLE policy_free_time (
    policy_id INTEGER NOT NULL REFERENCES policy (id) ON DELETE CASCADE,
    weekday   INTEGER NOT NULL CHECK (weekday BETWEEN 1 AND 7),
    from_min  INTEGER NOT NULL CHECK (from_min BETWEEN 0 AND 1439),
    to_min    INTEGER NOT NULL CHECK (to_min BETWEEN 0 AND 1440 AND to_min <> from_min),
    PRIMARY KEY (policy_id, weekday, from_min)
) STRICT, WITHOUT ROWID;

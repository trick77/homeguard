-- What the address gateway said about a public answer address, for display only. addr is written as query.answer_ip is:
-- IPv4 unmapped, IPv6 in its short form. checked_at is when the gateway was asked. routed: it knows a network (AS) for
-- the address; one it knows none for is stored too, asking again would cost again. Texts are '' and numbers 0 for
-- unknown.
CREATE TABLE addr_info (
    addr            TEXT    NOT NULL PRIMARY KEY,
    checked_at      INTEGER NOT NULL,
    routed          INTEGER NOT NULL CHECK (routed IN (0, 1)),
    asn             INTEGER NOT NULL DEFAULT 0,
    organization    TEXT    NOT NULL DEFAULT '',
    as_country      TEXT    NOT NULL DEFAULT '',
    category        TEXT    NOT NULL DEFAULT '',
    network_role    TEXT    NOT NULL DEFAULT '',
    prefix          TEXT    NOT NULL DEFAULT '',
    prefix_country  TEXT    NOT NULL DEFAULT '',
    ip_class        TEXT    NOT NULL DEFAULT '',
    hostname        TEXT    NOT NULL DEFAULT '',
    threat          TEXT    NOT NULL CHECK (threat IN ('clean', 'suspicious', 'malicious', 'unknown')),
    feed_count      INTEGER NOT NULL DEFAULT 0,
    reputation      TEXT    NOT NULL DEFAULT '' CHECK (reputation IN ('', 'pristine', 'good', 'fair', 'shady', 'poor',
        'dirty', 'evil')),
    flagged_percent REAL    NOT NULL DEFAULT 0
) STRICT;

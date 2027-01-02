-- What a device probably is, from its own answers and from what it asks for. A table of its own, apart from device.name
-- and device.kind: devices are recognised by the first and signals rated with the second, and a device could talk itself
-- into either. label is '' when only the kind is known, kind when it is not; both for no guess.
CREATE TABLE device_guess (
    device_id     INTEGER PRIMARY KEY REFERENCES device (id) ON DELETE CASCADE,
    label         TEXT    NOT NULL DEFAULT '',
    kind          TEXT    NOT NULL DEFAULT '',
    source        TEXT    NOT NULL DEFAULT '',   -- what it goes by, '' for no guess
    evidence      TEXT    NOT NULL DEFAULT '{}', -- JSON, as last found
    asked_at      INTEGER NOT NULL,              -- when it was last looked at, unix ms
    tries         INTEGER NOT NULL DEFAULT 0,    -- since it was last identified
    carried       INTEGER NOT NULL DEFAULT 0,    -- looks in a row that it answered without all of the evidence
    model_at      INTEGER,                      -- when the model was last asked
    model_key     TEXT    NOT NULL DEFAULT '',   -- a hash of what it was asked
    model_kind    TEXT    NOT NULL DEFAULT ''    -- what it answered
) STRICT;

-- What devices say when they ask for an address, heard on the network. By MAC: that is before the first lookup, when
-- there is no device yet.
CREATE TABLE dhcp_seen (
    mac          TEXT    PRIMARY KEY,
    hostname     TEXT    NOT NULL,
    vendor_class TEXT    NOT NULL,
    params       TEXT    NOT NULL, -- the options it asks for, in its order, '1,3,6'
    seen_at      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX dhcp_seen_seen_at ON dhcp_seen (seen_at);

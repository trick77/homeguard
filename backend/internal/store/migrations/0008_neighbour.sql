-- Who is online in the home network, by the host's neighbour table, whether it asks for names or not: a device that is
-- there and never asks escapes detection. Not a device: that is one that asked. first_seen begins anew after a time
-- nobody looked, what was asked then is not known, and for one that was away for over a day. name is the reverse lookup's, '' for none and for one that asks.
-- expected: the owner says that it need not ask.
CREATE TABLE neighbour (
    mac        TEXT    NOT NULL PRIMARY KEY,
    ip         TEXT    NOT NULL,
    name       TEXT    NOT NULL DEFAULT '',
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    expected   INTEGER NOT NULL DEFAULT 0 CHECK (expected IN (0, 1))
) STRICT;

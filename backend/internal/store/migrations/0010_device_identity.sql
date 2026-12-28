-- A device can have several MACs: a private address changes, the device stays.

-- The truth about who has a MAC. device.mac is from here on only the one the device was last seen under, for its vendor
-- and for display. joined says how the MAC came to the device: 'seen' by itself, 'name' by a merge that its name led
-- to, 'owner' by a merge the owner asked for. 0 in first_seen and last_seen is never, for one restored from a backup.
CREATE TABLE device_mac (
    mac        TEXT    NOT NULL PRIMARY KEY,
    device_id  INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    joined     TEXT    NOT NULL CHECK (joined IN ('seen', 'name', 'owner'))
) STRICT;
CREATE INDEX device_mac_device ON device_mac (device_id);
INSERT INTO device_mac (mac, device_id, first_seen, last_seen, joined)
SELECT mac, id, first_seen, last_seen, 'seen' FROM device WHERE mac IS NOT NULL;

-- The names a device reports about itself, as keys to compare by. A set, not one name: a device can report several. Two
-- devices may claim the same, that is what a merge is decided on. source says who told it, the reverse lookup or the
-- device itself: an answer replaces what the same source said before, and leaves the other's alone.
CREATE TABLE device_claim (
    device_id INTEGER NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    source    TEXT    NOT NULL CHECK (source IN ('ptr', 'announced')),
    claim     TEXT    NOT NULL,
    seen_at   INTEGER NOT NULL,
    PRIMARY KEY (device_id, source, claim)
) STRICT, WITHOUT ROWID;
CREATE INDEX device_claim_claim ON device_claim (claim);

-- The device this one probably is, a suggestion to the owner.
ALTER TABLE device ADD COLUMN same_as INTEGER REFERENCES device (id) ON DELETE SET NULL;
-- 1: the owner said it is a different device. Never suggested again, never merged by itself.
ALTER TABLE device ADD COLUMN same_as_off INTEGER NOT NULL DEFAULT 0 CHECK (same_as_off IN (0, 1));

-- The first round of naming asks every device again: what it answers is now more than a name to show.
UPDATE device SET name_checked_at = NULL;

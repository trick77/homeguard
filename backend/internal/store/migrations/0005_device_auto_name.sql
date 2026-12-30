-- The name that was looked up for a device, kept while the owner's own one shows in its place: '' for none, and always
-- '' while name_owner is 0, as it is the name itself then.
ALTER TABLE device ADD COLUMN auto_name TEXT NOT NULL DEFAULT '';
-- Those renamed before lost theirs: asked again in the next round.
UPDATE device SET name_checked_at = NULL WHERE name_owner = 1;

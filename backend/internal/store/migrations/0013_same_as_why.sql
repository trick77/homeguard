-- Why same_as is suggested: both report the same name, the other one says the address is its own, or both look up the same
-- rare names at the same moment. '' for a suggestion from before; without same_as it says nothing.
ALTER TABLE device ADD COLUMN same_as_why TEXT NOT NULL DEFAULT ''
    CHECK (same_as_why IN ('', 'name', 'address', 'lookups'));

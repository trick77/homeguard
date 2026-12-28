-- 1: the owner chose the name, no reverse lookup overwrites it.
ALTER TABLE device ADD COLUMN name_owner INTEGER NOT NULL DEFAULT 0 CHECK (name_owner IN (0, 1));

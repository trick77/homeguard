-- Policies: what is blocked can differ between devices.

-- Row 1 is the default policy, recognised by its id, never by its name. AUTOINCREMENT: the id of a deleted policy is
-- never given again, whoever still holds it in memory must not end up in the next one. paused_until is NULL for not
-- paused, a pause that has passed may stay in it.
CREATE TABLE policy (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL UNIQUE,
    paused_until INTEGER
) STRICT;
INSERT INTO policy (id, name, paused_until) VALUES (1, 'Default', NULL);

-- The lists of class ads and allow a policy uses; a threat list counts for every policy and is never in here.
-- list.enabled is the switch of a threat list; for the others it says that at least one policy uses them, and is
-- written together with this table.
CREATE TABLE policy_list (
    policy_id INTEGER NOT NULL REFERENCES policy (id) ON DELETE CASCADE,
    list_id   INTEGER NOT NULL REFERENCES list (id) ON DELETE CASCADE,
    PRIMARY KEY (policy_id, list_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX policy_list_list ON policy_list (list_id);
INSERT INTO policy_list (policy_id, list_id)
SELECT 1, id FROM list WHERE enabled = 1 AND class IN ('ads', 'allow');

-- rule gains the policy it belongs to, NULL for every policy. SQLite cannot change a primary key, so the table is
-- rebuilt; nothing references it. The index is on an expression: to a plain one every NULL is different.
CREATE TABLE rule_new (
    policy_id INTEGER REFERENCES policy (id) ON DELETE CASCADE,
    domain    TEXT    NOT NULL,
    action    TEXT    NOT NULL CHECK (action IN ('allow', 'block'))
) STRICT;
INSERT INTO rule_new (policy_id, domain, action)
SELECT NULL, domain, action FROM rule;
DROP TABLE rule;
ALTER TABLE rule_new RENAME TO rule;
CREATE UNIQUE INDEX rule_domain ON rule (coalesce(policy_id, 0), domain);

-- NULL is the only spelling of the default policy, 1 is never written: so the devices of a deleted policy fall back to
-- it by themselves. Read it as coalesce(policy_id, 1).
ALTER TABLE device ADD COLUMN policy_id INTEGER REFERENCES policy (id) ON DELETE SET NULL;

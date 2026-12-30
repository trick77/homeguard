-- A lookup of iCloud Private Relay raises no signal any more: Apple devices look it up with the relay switched off too.
-- The signals it raised were false, and what was declared normal because of them has nothing left to silence.
DELETE FROM signal WHERE kind = 'bypass' AND subject = 'private-relay';
DELETE FROM normal WHERE kind = 'bypass' AND subject = 'private-relay';

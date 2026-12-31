-- Decoy names are gone, and with them the incidents about one: they would read as hits on a threat list.
-- The CHECK on incident.origin still allows decoy, nothing writes it: SQLite cannot alter one, and delivery, signal and
-- incident reference the table. The note decoy on query stays until those rows expire: it is the largest table.

-- An open incident counted the hits of a threat list too once one had the name: that one stays, as what it is.
UPDATE incident SET origin = '' WHERE origin = 'decoy' AND EXISTS (SELECT 1 FROM query q
    WHERE q.device_id = incident.device_id AND q.rule = incident.indicator AND q.result = 'threat_blocked'
        AND q.note <> 'decoy');

-- A message about several names hangs on the newest one's incident. Still pending on a decoy's, it goes with it: the
-- others are held again, and the next message tells of them.
UPDATE incident SET held = 1, notified_with = NULL, notified_at = NULL, notified_passed = 0
WHERE state = 'open' AND origin <> 'decoy'
    AND notified_with IN (SELECT id FROM incident WHERE origin = 'decoy')
    AND EXISTS (SELECT 1 FROM delivery d WHERE d.incident_id = incident.notified_with
        AND d.created_at = incident.notified_at AND d.state = 'pending')
    AND NOT EXISTS (SELECT 1 FROM delivery d WHERE d.incident_id = incident.notified_with
        AND d.created_at = incident.notified_at AND d.state = 'sent');

DELETE FROM incident WHERE origin = 'decoy';
DROP TABLE decoy;

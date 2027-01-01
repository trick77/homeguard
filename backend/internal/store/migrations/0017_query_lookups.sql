-- An incident's lookups by name and by rule. Through query_device they took a walk over all queries of the device, and
-- an open incident asks for them every few seconds. Most queries match no rule, the second index leaves them out.
CREATE INDEX query_name ON query (device_id, name, id);
CREATE INDEX query_rule ON query (device_id, rule, id) WHERE rule <> '';

-- banned_at is NULL while the device is not banned: a banned one is refused every name.
-- query.note gains banned: the device was.
ALTER TABLE device ADD COLUMN banned_at INTEGER;

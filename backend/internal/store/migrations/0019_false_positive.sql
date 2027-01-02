-- 1: a list blocked the query, the owner allowed the name since and the statistics count it as allowed. Without a CHECK:
-- SQLite would read the whole log to test it.
ALTER TABLE query ADD COLUMN false_positive INTEGER NOT NULL DEFAULT 0;

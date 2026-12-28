-- The resolvers queries are forwarded to, asked in the order of position. address is the full spelling; the path of an
-- https:// one may hold an account's key, so it never goes to a log or an API answer in full.
CREATE TABLE upstream (
    id       INTEGER PRIMARY KEY,
    position INTEGER NOT NULL,
    address  TEXT    NOT NULL UNIQUE
) STRICT;

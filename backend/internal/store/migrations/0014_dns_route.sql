-- The owner's DNS routes: names asked of resolvers of their own. The first that covers a name counts, in the order of
-- position. AUTOINCREMENT: the query log and the statistics keep the id, a later route must not inherit them.
CREATE TABLE dns_route (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    position INTEGER NOT NULL,
    name     TEXT    NOT NULL UNIQUE
) STRICT;

-- A route's own domains, normalized, each with everything below it.
CREATE TABLE dns_route_domain (
    route_id INTEGER NOT NULL REFERENCES dns_route (id) ON DELETE CASCADE,
    domain   TEXT    NOT NULL,
    PRIMARY KEY (route_id, domain)
) STRICT, WITHOUT ROWID;

-- The lists whose names go by a route. It blocks nothing and is apart from policy_list: a list can be in both.
CREATE TABLE dns_route_list (
    route_id INTEGER NOT NULL REFERENCES dns_route (id) ON DELETE CASCADE,
    list_id  INTEGER NOT NULL REFERENCES list (id) ON DELETE CASCADE,
    PRIMARY KEY (route_id, list_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX dns_route_list_list ON dns_route_list (list_id);

-- The resolvers of a route, asked in the order of position. address is as in upstream, but always an encrypted one.
-- AUTOINCREMENT: a form left open names those it keeps by id, which must never be another one by then.
CREATE TABLE dns_route_upstream (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    route_id INTEGER NOT NULL REFERENCES dns_route (id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    address  TEXT    NOT NULL,
    UNIQUE (route_id, address)
) STRICT;

-- The route the answer came by, NULL for none. Without a foreign key, as list_id.
ALTER TABLE query ADD COLUMN route_id INTEGER;

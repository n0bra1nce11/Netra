-- A place is a site the user names. It holds the networks scanned there and
-- the runs imported into it. Every network known so far becomes a place.
CREATE TABLE places (id TEXT PRIMARY KEY, name TEXT NOT NULL) STRICT;
CREATE TABLE place_networks (network_id TEXT PRIMARY KEY, place_id TEXT NOT NULL REFERENCES places(id)) STRICT;
CREATE INDEX place_networks_place ON place_networks(place_id);
CREATE TABLE place_imports (run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE, place_id TEXT NOT NULL REFERENCES places(id)) STRICT;
WITH known(id) AS (
  SELECT network_id FROM runs UNION SELECT network_id FROM devices UNION SELECT network_id FROM services UNION SELECT network_id FROM endpoints
  UNION SELECT network_id FROM findings UNION SELECT coalesce(doc ->> '$.plan.network_id', '') FROM approvals
), called(id, name) AS (
  SELECT id, coalesce((SELECT name FROM networks n WHERE n.id = known.id),
    (SELECT nullif(doc ->> '$.network.prefix', '') FROM runs r WHERE r.network_id = known.id AND doc ->> '$.network.prefix' != '' ORDER BY started_at DESC LIMIT 1),
    (SELECT nullif(doc ->> '$.plan.network.prefix', '') FROM approvals a WHERE a.doc ->> '$.plan.network_id' = known.id LIMIT 1),
    'Network ' || substr(id, 1, 8))
  FROM known WHERE id != ''
), counted AS (SELECT id, name, row_number() OVER (PARTITION BY lower(name) ORDER BY id) AS k FROM called)
INSERT INTO places(id, name) SELECT id, name || CASE WHEN k = 1 THEN '' ELSE ' (' || k || ')' END FROM counted ORDER BY name, k;
INSERT INTO place_networks(network_id, place_id) SELECT id, id FROM places;

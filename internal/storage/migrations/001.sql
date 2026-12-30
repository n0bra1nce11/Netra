CREATE TABLE runs (
  id TEXT PRIMARY KEY, started_at INTEGER NOT NULL, source TEXT NOT NULL, state TEXT NOT NULL,
  network_id TEXT NOT NULL, search TEXT NOT NULL, doc TEXT NOT NULL
) STRICT;
CREATE INDEX runs_started ON runs(started_at DESC, id);
CREATE TABLE observations (
  run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, id TEXT NOT NULL,
  seq INTEGER NOT NULL, doc TEXT NOT NULL, PRIMARY KEY (run_id, id)
) STRICT, WITHOUT ROWID;
CREATE TABLE changes (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, network_id TEXT NOT NULL, at INTEGER NOT NULL,
  acknowledged INTEGER NOT NULL, search TEXT NOT NULL, doc TEXT NOT NULL
) STRICT;
CREATE INDEX changes_at ON changes(at DESC, id);
CREATE TABLE findings (
  id TEXT PRIMARY KEY, network_id TEXT NOT NULL, at INTEGER NOT NULL, stale INTEGER NOT NULL, acknowledged INTEGER NOT NULL, search TEXT NOT NULL, doc TEXT NOT NULL
) STRICT;
CREATE INDEX findings_current ON findings(network_id, stale);
CREATE TABLE devices (
  id TEXT PRIMARY KEY, network_id TEXT NOT NULL, sort TEXT NOT NULL, search TEXT NOT NULL, doc TEXT NOT NULL
) STRICT;
CREATE TABLE services (
  id TEXT PRIMARY KEY, network_id TEXT NOT NULL, sort TEXT NOT NULL, search TEXT NOT NULL, doc TEXT NOT NULL
) STRICT;
CREATE TABLE endpoints (
  id TEXT PRIMARY KEY, network_id TEXT NOT NULL, sort TEXT NOT NULL, search TEXT NOT NULL, doc TEXT NOT NULL
) STRICT;
CREATE TABLE applications (
  id TEXT PRIMARY KEY, sort TEXT NOT NULL, search TEXT NOT NULL, doc TEXT NOT NULL
) STRICT;
CREATE TABLE application_links (
  application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  endpoint_id TEXT NOT NULL REFERENCES endpoints(id), device_id TEXT NOT NULL, environment TEXT NOT NULL, confirmed_at INTEGER NOT NULL,
  PRIMARY KEY (application_id, endpoint_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE annotations (
  seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, subject TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL
) STRICT;
CREATE INDEX annotations_subject ON annotations(subject, seq);
CREATE TABLE approvals (
  id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL, doc TEXT NOT NULL
) STRICT;
CREATE TABLE schedules (id TEXT PRIMARY KEY, doc TEXT NOT NULL) STRICT;
CREATE TABLE schedule_events (
  seq INTEGER PRIMARY KEY, schedule_id TEXT NOT NULL, at INTEGER NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL
) STRICT;
CREATE INDEX schedule_events_schedule ON schedule_events(schedule_id, seq);
CREATE TABLE baselines (network_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id)) STRICT;
-- What the user calls a network.
CREATE TABLE networks (id TEXT PRIMARY KEY, name TEXT NOT NULL) STRICT;

package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// SaveApproval stores an approval.
func (s *Store) SaveApproval(ctx context.Context, a model.Approval) error {
	d, err := encode(a)
	if err != nil {
		return err
	}
	return s.write(ctx, "INSERT INTO approvals(id, expires_at, revoked, doc) VALUES(?,?,?,?)", a.ID, a.ExpiresAt.UnixNano(), a.Revoked, d)
}

// Approval returns an approval, expired and revoked ones included.
func (s *Store) Approval(ctx context.Context, id string) (model.Approval, error) {
	a, err := one[model.Approval](ctx, s, "SELECT doc FROM approvals WHERE id = ?", id)
	if err != nil {
		return a, err
	}
	revoked, err := s.Revoked(ctx, id)
	a.Revoked = a.Revoked || revoked
	return a, err
}

// Revoked reads whether an approval was withdrawn. It is asked before every
// connection, so that a revocation in one process stops a scan in another.
func (s *Store) Revoked(ctx context.Context, id string) (bool, error) {
	var r bool
	err := s.db.QueryRowContext(ctx, "SELECT revoked FROM approvals WHERE id = ?", id).Scan(&r)
	if errors.Is(err, sql.ErrNoRows) {
		return true, ErrNotFound
	}
	return r, err
}

// Approvals lists approvals, latest expiry first.
func (s *Store) Approvals(ctx context.Context) ([]model.Approval, error) {
	return many[model.Approval](ctx, s, "SELECT doc FROM approvals ORDER BY expires_at DESC LIMIT 500")
}

// RevokeApproval marks an approval as revoked. It cannot be undone.
func (s *Store) RevokeApproval(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(ctx, "UPDATE approvals SET revoked = 1, doc = json_set(doc, '$.revoked', json('true')) WHERE id = ?", id))
	})
}

// SaveSchedule stores or replaces a schedule.
func (s *Store) SaveSchedule(ctx context.Context, x model.Schedule) error {
	d, err := encode(x)
	if err != nil {
		return err
	}
	return s.write(ctx, "INSERT INTO schedules(id, doc) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET doc = excluded.doc", x.ID, d)
}

// UpdateSchedule replaces a schedule that still exists. It works at the storage
// limit too, because stopping a schedule must always be possible.
func (s *Store) UpdateSchedule(ctx context.Context, x model.Schedule) error {
	d, err := encode(x)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(ctx, "UPDATE schedules SET doc = ? WHERE id = ?", d, x.ID))
	})
}

// Schedules lists all schedules.
func (s *Store) Schedules(ctx context.Context) ([]model.Schedule, error) {
	return many[model.Schedule](ctx, s, "SELECT doc FROM schedules ORDER BY doc ->> '$.name', id")
}

// Schedule returns one schedule.
func (s *Store) Schedule(ctx context.Context, id string) (model.Schedule, error) {
	return one[model.Schedule](ctx, s, "SELECT doc FROM schedules WHERE id = ?", id)
}

// DeleteSchedule removes a schedule; its history stays.
func (s *Store) DeleteSchedule(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		return affected(tx.ExecContext(ctx, "DELETE FROM schedules WHERE id = ?", id))
	})
}

// maxEvents is how much history is kept of one schedule.
const maxEvents = 1000

// AddScheduleEvent appends to a schedule's history and drops what is beyond
// maxEvents. The history is small and bounded, so it is not held back at the
// storage limit.
func (s *Store) AddScheduleEvent(ctx context.Context, e model.ScheduleEvent) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO schedule_events(schedule_id, at, event, detail) VALUES(?,?,?,?)", e.ScheduleID, e.At.UnixNano(), e.Event, e.Detail); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM schedule_events WHERE schedule_id = ?1 AND seq <=
			(SELECT seq FROM schedule_events WHERE schedule_id = ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2)`, e.ScheduleID, maxEvents)
		return err
	})
}

// ScheduleEvents returns the latest events, newest first; of all schedules if
// id is empty.
func (s *Store) ScheduleEvents(ctx context.Context, id string) ([]model.ScheduleEvent, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT schedule_id, at, event, detail FROM schedule_events WHERE ? = '' OR schedule_id = ? ORDER BY seq DESC LIMIT 200", id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ScheduleEvent{}
	for rows.Next() {
		var e model.ScheduleEvent
		var at int64
		if err := rows.Scan(&e.ScheduleID, &at, &e.Event, &e.Detail); err != nil {
			return nil, err
		}
		e.At = time.Unix(0, at).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// Changes lists changes, newest first.
func (s *Store) Changes(ctx context.Context, q model.Query) (model.Page[model.Change], error) {
	f := network(q)
	if q.RunID != "" {
		f.and("run_id = ?", q.RunID)
	}
	return page[model.Change](ctx, s, "changes", "at DESC, id", q, f)
}

// Findings lists findings: current before out of date, new before seen, and
// then by how much they matter.
func (s *Store) Findings(ctx context.Context, q model.Query) (model.Page[model.Finding], error) {
	f := network(q)
	if q.RunID != "" { // the latest run that observed it
		f.and("doc ->> '$.run_id' = ?", q.RunID)
	}
	return page[model.Finding](ctx, s, "findings",
		"stale, acknowledged, CASE doc ->> '$.level' WHEN 'attention' THEN 0 WHEN 'review' THEN 1 ELSE 2 END, at DESC, id", q, f)
}

// CurrentFindings returns the findings of a network that are not out of date.
func (s *Store) CurrentFindings(ctx context.Context, networkID string) ([]model.Finding, error) {
	return many[model.Finding](ctx, s, "SELECT doc FROM findings WHERE network_id = ? AND stale = 0", networkID)
}

// Finding returns one finding.
func (s *Store) Finding(ctx context.Context, id string) (model.Finding, error) {
	return one[model.Finding](ctx, s, "SELECT doc FROM findings WHERE id = ?", id)
}

// Unacknowledged counts what the user has not acknowledged yet.
func (s *Store) Unacknowledged(ctx context.Context) (changes, findings int, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM changes WHERE acknowledged = 0), (SELECT count(*) FROM findings WHERE acknowledged = 0 AND stale = 0)").Scan(&changes, &findings)
	return changes, findings, err
}

// Summary counts what is current.
func (s *Store) Summary(ctx context.Context) (model.Summary, error) {
	out := model.Summary{SchemaVersion: model.SchemaVersion, Services: []model.NameCount{}, Levels: map[model.FindingLevel]int{}}
	each := func(query string, f func(name string, n int)) error {
		rows, err := s.db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			var n int
			if err := rows.Scan(&name, &n); err != nil {
				return err
			}
			f(name, n)
		}
		return rows.Err()
	}
	if err := each("SELECT coalesce(doc ->> '$.hint.name', '') AS name, count(*) AS n FROM services WHERE doc ->> '$.state' = 'open' GROUP BY name ORDER BY n DESC, name",
		func(name string, n int) { out.Services = append(out.Services, model.NameCount{Name: name, Count: n}) }); err != nil {
		return out, err
	}
	err := each("SELECT doc ->> '$.level', count(*) FROM findings WHERE stale = 0 GROUP BY 1",
		func(name string, n int) { out.Levels[model.FindingLevel(name)] = n })
	return out, err
}

// Acknowledge marks a change or a finding as seen.
func (s *Store) Acknowledge(ctx context.Context, kind, id string) error {
	query := map[string]string{
		"change":  "UPDATE changes SET acknowledged = 1, doc = json_set(doc, '$.acknowledged', json('true')) WHERE id = ?",
		"finding": "UPDATE findings SET acknowledged = 1, doc = json_set(doc, '$.acknowledged', json('true')) WHERE id = ?",
	}[kind]
	if query == "" {
		return ErrNotFound
	}
	return s.tx(ctx, func(tx *sql.Tx) error { return affected(tx.ExecContext(ctx, query, id)) })
}

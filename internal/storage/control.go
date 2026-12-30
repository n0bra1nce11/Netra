package storage

import (
	"context"
	"database/sql"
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
	return one[model.Approval](ctx, s, "SELECT doc FROM approvals WHERE id = ?", id)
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

// AddScheduleEvent appends to a schedule's history.
func (s *Store) AddScheduleEvent(ctx context.Context, e model.ScheduleEvent) error {
	return s.write(ctx, "INSERT INTO schedule_events(schedule_id, at, event, detail) VALUES(?,?,?,?)", e.ScheduleID, e.At.UnixNano(), e.Event, e.Detail)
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
	var f filter
	if q.RunID != "" {
		f.and("run_id = ?", q.RunID)
	}
	return page[model.Change](ctx, s, "changes", "at DESC, id", q, f)
}

// Findings lists findings, newest first.
func (s *Store) Findings(ctx context.Context, q model.Query) (model.Page[model.Finding], error) {
	return page[model.Finding](ctx, s, "findings", "at DESC, id", q, filter{})
}

// Finding returns one finding.
func (s *Store) Finding(ctx context.Context, id string) (model.Finding, error) {
	return one[model.Finding](ctx, s, "SELECT doc FROM findings WHERE id = ?", id)
}

// Unacknowledged counts what the user has not acknowledged yet.
func (s *Store) Unacknowledged(ctx context.Context) (changes, findings int, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM changes WHERE acknowledged = 0), (SELECT count(*) FROM findings WHERE acknowledged = 0)").Scan(&changes, &findings)
	return changes, findings, err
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

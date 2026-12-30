package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
)

// Scan is everything one run adds to the database, stored in one transaction.
type Scan struct {
	Run          model.Run
	Observations []model.Observation
	Coverage     model.Coverage
	Devices      []model.Device
	Services     []model.Service
	Endpoints    []model.Endpoint
	Changes      []model.Change
	Findings     []model.Finding
}

// SaveRun stores a run and its evidence only.
func (s *Store) SaveRun(ctx context.Context, run model.Run, obs []model.Observation, c model.Coverage) error {
	return s.SaveScan(ctx, Scan{Run: run, Observations: obs, Coverage: c})
}

type put struct {
	query string
	args  []any
}

func encode(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func searchText(parts ...string) string { return strings.ToLower(strings.Join(parts, "\n")) }

// SaveScan stores a run with what was derived from it.
func (s *Store) SaveScan(ctx context.Context, in Scan) error {
	r := in.Run
	if r.ID == "" || !r.State.Done() {
		return errors.New("storage: a run is stored once, when it is done")
	}
	r.SchemaVersion, r.Observations = model.SchemaVersion, len(in.Observations)
	r.Error, _ = sanitize.Text(r.Error)
	in.Coverage.Reason, _ = sanitize.Text(in.Coverage.Reason)
	r.Coverage = in.Coverage
	var puts []put
	size := 0
	add := func(v any, query string, args ...any) error {
		d, err := encode(v)
		if err != nil {
			return err
		}
		size += 2*len(d) + 200 // text for searching, indexes and page overhead
		puts = append(puts, put{query, append(args, d)})
		return nil
	}
	err := add(r, "INSERT INTO runs(id, started_at, source, state, network_id, search, doc) VALUES(?,?,?,?,?,?,?)",
		r.ID, r.StartedAt.UnixNano(), string(r.Source), string(r.State), r.NetworkID, searchText(r.ID, r.ScopeName, r.Profile, string(r.State)))
	if err != nil {
		return err
	}
	for i, o := range in.Observations {
		o = sanitize.Observation(o)
		if err := model.ValidateObservation(o); err != nil {
			return err
		}
		if err := add(o, "INSERT INTO observations(run_id, id, seq, doc) VALUES(?,?,?,?)", r.ID, o.ID, i); err != nil {
			return err
		}
	}
	for _, d := range in.Devices {
		if err := add(d, upsert("devices", "network_id"), d.ID, d.NetworkID, sortKey(d.Address, 0), searchText(d.Address, d.MAC, d.Label)); err != nil {
			return err
		}
	}
	for _, x := range in.Services {
		if err := add(x, upsert("services", "network_id"), x.ID, x.NetworkID, sortKey(x.Address, x.Port), searchText(fmt.Sprintf("%s:%d", x.Address, x.Port), x.Hint.Name, x.Hint.Product)); err != nil {
			return err
		}
	}
	for _, e := range in.Endpoints {
		if err := add(e, upsert("endpoints", "network_id"), e.ID, e.NetworkID, sortKey(e.Address, e.Port),
			searchText(e.URL, fmt.Sprintf("%s:%d", e.Address, e.Port), e.Web.Title, strings.Join(e.Web.Technologies, " "))); err != nil {
			return err
		}
	}
	for _, c := range in.Changes {
		if err := add(c, "INSERT INTO changes(id, run_id, at, acknowledged, search, doc) VALUES(?,?,?,?,?,?)",
			c.ID, r.ID, c.DetectedAt.UnixNano(), c.Acknowledged, searchText(c.Address, c.Hostname, string(c.Kind), c.Detail)); err != nil {
			return err
		}
	}
	for _, f := range in.Findings {
		if err := add(f, "INSERT INTO findings(id, at, acknowledged, search, doc) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET at=excluded.at, acknowledged=excluded.acknowledged, search=excluded.search, doc=excluded.doc",
			f.ID, f.ObservedAt.UnixNano(), f.Acknowledged, searchText(f.Address, f.Hostname, f.Rule, f.Title)); err != nil {
			return err
		}
	}
	if err := s.room(ctx, size); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, p := range puts {
			if _, err := tx.ExecContext(ctx, p.query, p.args...); err != nil {
				return err
			}
		}
		return nil
	})
}

func upsert(table, extra string) string {
	return "INSERT INTO " + table + "(id, " + extra + ", sort, search, doc) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET sort=excluded.sort, search=excluded.search, doc=excluded.doc"
}

// one reads a single document.
func one[T any](ctx context.Context, s *Store, query string, args ...any) (T, error) {
	var v T
	var d string
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&d)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	}
	if err != nil {
		return v, err
	}
	return v, json.Unmarshal([]byte(d), &v)
}

// many reads all documents a query yields.
func many[T any](ctx context.Context, s *Store, query string, args ...any) ([]T, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var d string
		var v T
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(d), &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type filter struct {
	where []string
	args  []any
}

func (f *filter) and(cond string, args ...any) {
	f.where = append(f.where, cond)
	f.args = append(f.args, args...)
}

func (f *filter) sql() string {
	if len(f.where) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(f.where, " AND ")
}

// page reads one page of a table. table and order are constants in this
// package, never input.
func page[T any](ctx context.Context, s *Store, table, order string, q model.Query, f filter) (model.Page[T], error) {
	q = q.Normalize()
	if q.Search != "" {
		f.and("instr(search, ?) > 0", strings.ToLower(q.Search))
	}
	p := model.Page[T]{SchemaVersion: model.SchemaVersion, Limit: q.Limit, Offset: q.Offset, Items: []T{}}
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table+f.sql(), f.args...).Scan(&p.Total); err != nil {
		return p, err
	}
	items, err := many[T](ctx, s, "SELECT doc FROM "+table+f.sql()+" ORDER BY "+order+" LIMIT ? OFFSET ?", append(f.args, q.Limit, q.Offset)...)
	if err != nil {
		return p, err
	}
	p.Items = items
	return p, nil
}

func network(q model.Query) (f filter) {
	if q.NetworkID != "" {
		f.and("network_id = ?", q.NetworkID)
	}
	return f
}

// Run returns one run.
func (s *Store) Run(ctx context.Context, id string) (model.Run, error) {
	return one[model.Run](ctx, s, "SELECT doc FROM runs WHERE id = ?", id)
}

// Runs lists runs, newest first.
func (s *Store) Runs(ctx context.Context, q model.Query) (model.Page[model.Run], error) {
	return page[model.Run](ctx, s, "runs", "started_at DESC, id", q, network(q))
}

// PreviousRun returns the latest live run of a network that started before
// the given one and has the same scope name and profile.
func (s *Store) PreviousRun(ctx context.Context, r model.Run) (model.Run, error) {
	return one[model.Run](ctx, s, `SELECT doc FROM runs WHERE network_id = ? AND source = 'native' AND id != ? AND started_at < ?
		AND doc ->> '$.coverage.attempted' > 0 AND coalesce(doc ->> '$.scope_name', '') = ? AND coalesce(doc ->> '$.profile', '') = ?
		ORDER BY started_at DESC LIMIT 1`, r.NetworkID, r.ID, r.StartedAt.UnixNano(), r.ScopeName, r.Profile)
}

// Observations returns the evidence of a run.
func (s *Store) Observations(ctx context.Context, id string) ([]model.Observation, error) {
	return many[model.Observation](ctx, s, "SELECT doc FROM observations WHERE run_id = ? ORDER BY seq", id)
}

// DeleteRun removes a run and its evidence. The inventory keeps what it
// learnt from it. A baseline must be moved first.
func (s *Store) DeleteRun(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM baselines WHERE run_id = ?", id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errors.New("the run is a baseline; choose another baseline first")
		}
		return affected(tx.ExecContext(ctx, "DELETE FROM runs WHERE id = ?", id))
	})
}

// DeleteRunsBefore removes runs that started before t, except baselines, and
// returns how many. It is only ever called on the user's request.
func (s *Store) DeleteRunsBefore(ctx context.Context, t time.Time) (int, error) {
	var n int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, "DELETE FROM runs WHERE started_at < ? AND id NOT IN (SELECT run_id FROM baselines)", t.UnixNano())
		if err != nil {
			return err
		}
		n, err = r.RowsAffected()
		return err
	})
	return int(n), err
}

func affected(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return ErrNotFound
}

// SetBaseline makes a run the reference of its network.
func (s *Store) SetBaseline(ctx context.Context, runID string) error {
	r, err := s.Run(ctx, runID)
	if err != nil {
		return err
	}
	if r.Source != model.SourceNative || r.NetworkID == "" {
		return errors.New("only a live scan can be a baseline")
	}
	return s.write(ctx, "INSERT INTO baselines(network_id, run_id) VALUES(?,?) ON CONFLICT(network_id) DO UPDATE SET run_id = excluded.run_id", r.NetworkID, r.ID)
}

// Baseline returns the reference run of a network.
func (s *Store) Baseline(ctx context.Context, networkID string) (model.Run, error) {
	return one[model.Run](ctx, s, "SELECT r.doc FROM baselines b JOIN runs r ON r.id = b.run_id WHERE b.network_id = ?", networkID)
}

func (s *Store) write(ctx context.Context, query string, args ...any) error {
	if err := s.room(ctx, 4096); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, query, args...); return err })
}

// LatestRuns returns the newest live run of every network.
func (s *Store) LatestRuns(ctx context.Context) ([]model.Run, error) {
	return many[model.Run](ctx, s, `SELECT doc FROM (SELECT doc, max(started_at) AS at FROM runs WHERE source = 'native' GROUP BY network_id) ORDER BY at DESC LIMIT 50`)
}

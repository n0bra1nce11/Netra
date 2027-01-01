package storage

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	OutOfDate    []string // findings that no longer apply
	PlaceID      string   // where an imported run goes; a scan goes with its network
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
	if in.Run.ID == "" || !in.Run.State.Done() {
		return errors.New("storage: a run is stored once, when it is done")
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := keepStatements(ctx, tx, &in); err != nil {
			return err
		}
		if in.Run.Source == model.SourceNative {
			if err := settle(ctx, tx, in.Run.NetworkID, in.Run.Network.Prefix, model.PlaceChoice{}, in.Run.StartedAt); err != nil {
				return err
			}
		}
		puts, size, err := in.puts()
		if err != nil {
			return err
		}
		if err := s.roomIn(ctx, tx, size); err != nil {
			return err
		}
		for _, p := range puts {
			if _, err := tx.ExecContext(ctx, p.query, p.args...); err != nil {
				return err
			}
		}
		if in.Run.Source == model.SourceNative || in.PlaceID == "" {
			return nil
		}
		if _, err := choose(ctx, tx, model.PlaceChoice{ID: in.PlaceID}, in.Run.StartedAt); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO place_imports(run_id, place_id) VALUES(?, ?)", in.Run.ID, in.PlaceID)
		return err
	})
}

// keepStatements carries what the user said about a record over to its new
// version. It reads inside the transaction: the user may have said it in
// another process after the inventory was read.
func keepStatements(ctx context.Context, tx *sql.Tx, in *Scan) error {
	in.Devices, in.Services, in.Findings = slices.Clone(in.Devices), slices.Clone(in.Services), slices.Clone(in.Findings)
	old := func(table, id string, v any) (bool, error) {
		var d string
		err := tx.QueryRowContext(ctx, "SELECT doc FROM "+table+" WHERE id = ?", id).Scan(&d)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		return true, json.Unmarshal([]byte(d), v)
	}
	for i := range in.Devices {
		var x model.Device
		if ok, err := old("devices", in.Devices[i].ID, &x); err != nil {
			return err
		} else if ok {
			in.Devices[i].Label, in.Devices[i].Reviewed = x.Label, x.Reviewed
		}
	}
	for i := range in.Services {
		var x model.Service
		if ok, err := old("services", in.Services[i].ID, &x); err != nil {
			return err
		} else if ok {
			in.Services[i].Reviewed = x.Reviewed
		}
	}
	for i := range in.Findings {
		var x model.Finding
		if ok, err := old("findings", in.Findings[i].ID, &x); err != nil {
			return err
		} else if ok {
			f := &in.Findings[i]
			f.Occurrences = x.Occurrences + 1
			// What was acknowledged is this evidence about this device, not
			// whatever is found at the address later.
			f.Acknowledged = x.Acknowledged && x.Evidence == f.Evidence && x.Level == f.Level && x.DeviceID == f.DeviceID
		}
	}
	return nil
}

// puts returns the statements that store a scan and about how many bytes they
// need.
func (in Scan) puts() (puts []put, size int, err error) {
	r := in.Run
	r.SchemaVersion, r.Observations = model.SchemaVersion, len(in.Observations)
	r.Error, _ = sanitize.Text(r.Error)
	in.Coverage.Reason, _ = sanitize.Text(in.Coverage.Reason)
	r.Coverage = in.Coverage
	add := func(v any, query string, args ...any) {
		d, eerr := encode(v)
		err = errors.Join(err, eerr)
		size += 2*len(d) + 200 // text for searching, indexes and page overhead
		puts = append(puts, put{query, append(args, d)})
	}
	add(r, "INSERT INTO runs(id, started_at, source, state, network_id, search, doc) VALUES(?,?,?,?,?,?,?)",
		r.ID, r.StartedAt.UnixNano(), string(r.Source), string(r.State), r.NetworkID, searchText(r.ID, r.ScopeName, r.Profile, string(r.State)))
	for i, o := range in.Observations {
		o = sanitize.Observation(o)
		if err := model.ValidateObservation(o); err != nil {
			return nil, 0, err
		}
		add(o, "INSERT INTO observations(run_id, id, seq, doc) VALUES(?,?,?,?)", r.ID, o.ID, i)
	}
	for _, d := range in.Devices {
		add(d, upsert("devices"), d.ID, d.NetworkID, sortKey(d.Address, 0), searchText(d.Address, d.MAC, d.Label))
	}
	for _, x := range in.Services {
		add(x, upsert("services"), x.ID, x.NetworkID, sortKey(x.Address, x.Port), searchText(fmt.Sprintf("%s:%d", x.Address, x.Port), x.Hint.Name, x.Hint.Product))
	}
	for _, e := range in.Endpoints {
		add(e, upsert("endpoints"), e.ID, e.NetworkID, sortKey(e.Address, e.Port),
			searchText(e.URL, fmt.Sprintf("%s:%d", e.Address, e.Port), e.Web.Title, strings.Join(e.Web.Technologies, " ")))
	}
	for _, c := range in.Changes {
		add(c, "INSERT INTO changes(id, run_id, network_id, at, acknowledged, search, doc) VALUES(?,?,?,?,?,?,?)",
			c.ID, r.ID, r.NetworkID, c.DetectedAt.UnixNano(), c.Acknowledged, searchText(c.Address, c.Hostname, string(c.Kind), c.Detail))
	}
	for _, f := range in.Findings {
		add(f, `INSERT INTO findings(id, network_id, at, stale, acknowledged, search, doc) VALUES(?,?,?,0,?,?,?)
			ON CONFLICT(id) DO UPDATE SET at=excluded.at, stale=0, acknowledged=excluded.acknowledged, search=excluded.search, doc=excluded.doc`,
			f.ID, r.NetworkID, f.ObservedAt.UnixNano(), f.Acknowledged, searchText(f.Address, f.Hostname, f.Rule, f.Title))
	}
	for _, id := range in.OutOfDate {
		puts = append(puts, put{"UPDATE findings SET stale = 1, doc = json_set(doc, '$.stale', json('true')) WHERE id = ?", []any{id}})
	}
	return puts, size, err
}

func upsert(table string) string {
	return "INSERT INTO " + table + "(id, network_id, sort, search, doc) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET sort=excluded.sort, search=excluded.search, doc=excluded.doc"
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
	doc   string // what to read, if not the whole document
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
	items, err := many[T](ctx, s, "SELECT "+cmp.Or(f.doc, "doc")+" FROM "+table+f.sql()+" ORDER BY "+order+" LIMIT ? OFFSET ?", append(f.args, q.Limit, q.Offset)...)
	if err != nil {
		return p, err
	}
	p.Items = items
	return p, nil
}

func network(q model.Query) (f filter) {
	if q.NetworkID != "" { // the beginning of the ID is enough
		f.and("substr(network_id, 1, length(?)) = ?", q.NetworkID, q.NetworkID)
	}
	f.inPlace(q.PlaceID)
	return f
}

// Run returns one run.
func (s *Store) Run(ctx context.Context, id string) (model.Run, error) {
	return one[model.Run](ctx, s, "SELECT doc FROM runs WHERE id = ?", id)
}

// Runs lists runs, newest first, without the ports of each target.
func (s *Store) Runs(ctx context.Context, q model.Query) (model.Page[model.Run], error) {
	place := q.PlaceID
	q.PlaceID = ""
	f := network(q)
	if place != "" { // imported runs have no network
		f.and("(network_id IN (SELECT network_id FROM place_networks WHERE place_id = ?) OR id IN (SELECT run_id FROM place_imports WHERE place_id = ?))", place, place)
	}
	f.doc = "json_remove(doc, '$.coverage.targets')"
	return page[model.Run](ctx, s, "runs", "started_at DESC, id", q, f)
}

// EarlierRuns returns the latest live runs of a network that started before the
// given one and have the same scope name and profile, newest first.
func (s *Store) EarlierRuns(ctx context.Context, r model.Run) ([]model.Run, error) {
	return many[model.Run](ctx, s, `SELECT doc FROM runs WHERE network_id = ? AND source = 'native' AND id != ? AND started_at < ?
		AND doc ->> '$.coverage.attempted' > 0 AND coalesce(doc ->> '$.scope_name', '') = ? AND coalesce(doc ->> '$.profile', '') = ?
		ORDER BY started_at DESC LIMIT 20`, r.NetworkID, r.ID, r.StartedAt.UnixNano(), r.ScopeName, r.Profile)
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
			return ErrBaseline
		}
		if err := affected(tx.ExecContext(ctx, "DELETE FROM runs WHERE id = ?", id)); err != nil {
			return err
		}
		return forgetNetworks(ctx, tx)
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
		if n, err = r.RowsAffected(); err != nil {
			return err
		}
		return forgetNetworks(ctx, tx)
	})
	return int(n), err
}

// forgetNetworks removes the names of networks whose last run is gone.
func forgetNetworks(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM networks WHERE id NOT IN (SELECT network_id FROM runs WHERE source = 'native')")
	return err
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
	if err := s.room(ctx, 4096); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO baselines(network_id, run_id) VALUES(?,?) ON CONFLICT(network_id) DO UPDATE SET run_id = excluded.run_id", r.NetworkID, r.ID); err != nil {
			return err
		}
		return deviationsOutOfDate(ctx, tx, r.NetworkID)
	})
}

// deviationsOutOfDate retires findings about a baseline that is replaced.
func deviationsOutOfDate(ctx context.Context, tx *sql.Tx, networkID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE findings SET stale = 1, doc = json_set(doc, '$.stale', json('true'))
		WHERE network_id = ? AND stale = 0 AND doc ->> '$.rule' = 'baseline-deviation'`, networkID)
	return err
}

// Baselines returns the reference run of each network that has one.
func (s *Store) Baselines(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT network_id, run_id FROM baselines")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, r string
		if err := rows.Scan(&n, &r); err != nil {
			return nil, err
		}
		out[n] = r
	}
	return out, rows.Err()
}

// ClearBaseline removes the reference of a network.
func (s *Store) ClearBaseline(ctx context.Context, networkID string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, "DELETE FROM baselines WHERE network_id = ?", networkID)); err != nil {
			return err
		}
		return deviationsOutOfDate(ctx, tx, networkID)
	})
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
	return many[model.Run](ctx, s, `SELECT doc FROM (SELECT doc, max(started_at) AS at FROM runs WHERE source = 'native' GROUP BY network_id) ORDER BY at DESC LIMIT 500`)
}

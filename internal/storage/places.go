package storage

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// Errors about places.
var (
	ErrPlaceTaken = errors.New("another place has this name already")
	ErrPlaceFull  = errors.New("the place holds scans; move its networks to another place first")
	ErrPlaced     = errors.New("this network belongs to another place already; move it there first")
	ErrNotImport  = errors.New("only an imported run is put in a place by itself; a scan belongs where its network is")
)

// inPlace narrows records of networks to one place. Every list and total goes
// through it.
func (f *filter) inPlace(place string) {
	if place != "" {
		f.and("network_id IN (SELECT network_id FROM place_networks WHERE place_id = ?)", place)
	}
}

func placeID(ctx context.Context, tx *sql.Tx, name string) (string, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, name FROM places")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var id, n string
		if err := rows.Scan(&id, &n); err != nil {
			return "", err
		}
		if strings.EqualFold(n, name) {
			return id, nil
		}
	}
	return "", rows.Err()
}

// choose returns the place a choice names, and makes it if it is new.
func choose(ctx context.Context, tx *sql.Tx, c model.PlaceChoice, at time.Time) (string, error) {
	if c.ID != "" {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM places WHERE id = ?", c.ID).Scan(&n); err != nil {
			return "", err
		} else if n == 0 {
			return "", ErrNotFound
		}
		return c.ID, nil
	}
	if c.Name == "" {
		return "", errors.New("a place needs a name")
	}
	if taken, err := placeID(ctx, tx, c.Name); err != nil {
		return "", err
	} else if taken != "" {
		return "", ErrPlaceTaken
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	if _, err := tx.ExecContext(ctx, "INSERT INTO places(id, name) VALUES(?, ?)", id, c.Name); err != nil {
		return "", err
	}
	return id, note(ctx, tx, at, "place:"+id, "name", fmt.Sprintf("name %q", c.Name))
}

// settle makes sure that a network has a place. A network without one goes
// where the choice says, or to a new place called by its addresses.
func settle(ctx context.Context, tx *sql.Tx, networkID, prefix string, c model.PlaceChoice, at time.Time) error {
	if networkID == "" {
		return nil
	}
	var now string
	err := tx.QueryRowContext(ctx, "SELECT place_id FROM place_networks WHERE network_id = ?", networkID).Scan(&now)
	if err == nil {
		if c == (model.PlaceChoice{}) {
			return nil
		}
		want := c.ID
		if want == "" {
			if want, err = placeID(ctx, tx, c.Name); err != nil {
				return err
			}
		}
		if want != now {
			return ErrPlaced
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if c == (model.PlaceChoice{}) {
		base := cmp.Or(prefix, "Network "+networkID[:min(8, len(networkID))])
		c.Name = base
		for k := 2; ; k++ {
			taken, err := placeID(ctx, tx, c.Name)
			if err != nil {
				return err
			}
			if taken == "" {
				break
			}
			c.Name = fmt.Sprintf("%s (%d)", base, k)
		}
	}
	id, err := choose(ctx, tx, c, at)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO place_networks(network_id, place_id) VALUES(?, ?)", networkID, id)
	return err
}

// SaveApprovalIn stores an approval and settles the place of its network.
func (s *Store) SaveApprovalIn(ctx context.Context, a model.Approval, c model.PlaceChoice) error {
	d, err := encode(a)
	if err != nil {
		return err
	}
	if err := s.room(ctx, len(d)+4096); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := settle(ctx, tx, a.Plan.NetworkID, a.Plan.Network.Prefix, c, a.ApprovedAt); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO approvals(id, expires_at, revoked, doc) VALUES(?,?,?,?)", a.ID, a.ExpiresAt.UnixNano(), a.Revoked, d)
		return err
	})
}

// Places lists the places in the order they were made, with the IDs of their
// networks and what is counted in them.
func (s *Store) Places(ctx context.Context) ([]model.Place, error) {
	out := []model.Place{}
	at := map[string]int{}
	each := func(query string, f func(*sql.Rows) error) error {
		rows, err := s.db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := f(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	err := each("SELECT id, name FROM places ORDER BY rowid", func(r *sql.Rows) error {
		p := model.Place{Networks: []model.PlaceNetwork{}}
		err := r.Scan(&p.ID, &p.Name)
		at[p.ID] = len(out)
		out = append(out, p)
		return err
	})
	if err != nil {
		return nil, err
	}
	pairs := func(query string, f func(p *model.Place, v string)) {
		err = errors.Join(err, each(query, func(r *sql.Rows) error {
			var id, v string
			if err := r.Scan(&id, &v); err != nil {
				return err
			}
			if i, ok := at[id]; ok { // made meanwhile otherwise
				f(&out[i], v)
			}
			return nil
		}))
	}
	pairs("SELECT place_id, network_id FROM place_networks ORDER BY rowid", func(p *model.Place, v string) { p.Networks = append(p.Networks, model.PlaceNetwork{ID: v}) })
	pairs("SELECT place_id, run_id FROM place_imports ORDER BY rowid", func(p *model.Place, v string) { p.Imports = append(p.Imports, v) })
	pairs("SELECT p.place_id, s.id FROM schedules s JOIN approvals a ON a.id = s.doc ->> '$.approval_id' JOIN place_networks p ON p.network_id = a.doc ->> '$.plan.network_id' WHERE s.doc ->> '$.state' = 'paused'", func(p *model.Place, _ string) { p.Paused++ })
	for table, f := range map[string]func(p *model.Place) *int{
		"devices":                        func(p *model.Place) *int { return &p.Devices },
		"changes WHERE acknowledged = 0": func(p *model.Place) *int { return &p.OpenChanges },
		"findings WHERE acknowledged = 0 AND stale = 0": func(p *model.Place) *int { return &p.OpenFindings },
	} {
		err = errors.Join(err, each("SELECT place_id, count(*) FROM place_networks JOIN (SELECT network_id FROM "+table+") USING (network_id) GROUP BY 1", func(r *sql.Rows) error {
			var id string
			var n int
			if err := r.Scan(&id, &n); err != nil {
				return err
			}
			if i, ok := at[id]; ok {
				*f(&out[i]) = n
			}
			return nil
		}))
	}
	return out, err
}

// NamePlace changes the name of a place.
func (s *Store) NamePlace(ctx context.Context, id, name string, at time.Time) error {
	if err := s.room(ctx, 4096); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if taken, err := placeID(ctx, tx, name); err != nil {
			return err
		} else if taken != "" && taken != id {
			return ErrPlaceTaken
		}
		if err := affected(tx.ExecContext(ctx, "UPDATE places SET name = ? WHERE id = ?", name, id)); err != nil {
			return err
		}
		return note(ctx, tx, at, "place:"+id, "name", fmt.Sprintf("name %q", name))
	})
}

// MoveNetwork puts a network with all its records in another place. A place
// left with nothing goes away.
func (s *Store) MoveNetwork(ctx context.Context, networkID string, c model.PlaceChoice, at time.Time) error {
	if err := s.room(ctx, 4096); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		to, err := choose(ctx, tx, c, at)
		if err != nil {
			return err
		}
		if err := affected(tx.ExecContext(ctx, "UPDATE place_networks SET place_id = ? WHERE network_id = ?", to, networkID)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM places WHERE id NOT IN (SELECT place_id FROM place_networks) AND id NOT IN (SELECT place_id FROM place_imports)`); err != nil {
			return err
		}
		return note(ctx, tx, at, "network:"+networkID, "place", "place "+to)
	})
}

// MoveImport puts an imported run in a place.
func (s *Store) MoveImport(ctx context.Context, runID, place string, at time.Time) error {
	r, err := s.Run(ctx, runID)
	if err != nil {
		return err
	}
	if r.Source != model.SourceImport {
		return ErrNotImport
	}
	if err := s.room(ctx, 4096); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := choose(ctx, tx, model.PlaceChoice{ID: cmp.Or(place, "-")}, at); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO place_imports(run_id, place_id) VALUES(?, ?) ON CONFLICT(run_id) DO UPDATE SET place_id = excluded.place_id", runID, place)
		return err
	})
}

// RemovePlace removes a place that holds no scan and no device.
func (s *Store) RemovePlace(ctx context.Context, id string, at time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM place_imports WHERE place_id = ?1)
			+ (SELECT count(*) FROM place_networks p WHERE place_id = ?1 AND (EXISTS (SELECT 1 FROM runs r WHERE r.network_id = p.network_id) OR EXISTS (SELECT 1 FROM devices d WHERE d.network_id = p.network_id)))`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrPlaceFull
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM place_networks WHERE place_id = ?", id); err != nil {
			return err
		}
		if err := affected(tx.ExecContext(ctx, "DELETE FROM places WHERE id = ?", id)); err != nil {
			return err
		}
		return note(ctx, tx, at, "place:"+id, "removed", "")
	})
}

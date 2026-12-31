package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/registry"
)

// sortKey orders addresses by number instead of by text.
func sortKey(addr string, port uint16) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	b := a.As16()
	return fmt.Sprintf("%x:%05d", b[:], port)
}

// Devices lists devices.
func (s *Store) Devices(ctx context.Context, q model.Query) (model.Page[model.Device], error) {
	return page[model.Device](ctx, s, "devices", "sort, id", q, network(q))
}

// Device returns one device.
func (s *Store) Device(ctx context.Context, id string) (model.Device, error) {
	return one[model.Device](ctx, s, "SELECT doc FROM devices WHERE id = ?", id)
}

// Services lists services.
func (s *Store) Services(ctx context.Context, q model.Query) (model.Page[model.Service], error) {
	return page[model.Service](ctx, s, "services", "sort, id", q, network(q))
}

// Service returns one service.
func (s *Store) Service(ctx context.Context, id string) (model.Service, error) {
	return one[model.Service](ctx, s, "SELECT doc FROM services WHERE id = ?", id)
}

// Endpoints lists web endpoints.
func (s *Store) Endpoints(ctx context.Context, q model.Query) (model.Page[model.Endpoint], error) {
	return page[model.Endpoint](ctx, s, "endpoints", "sort, id", q, network(q))
}

// Endpoint returns one endpoint.
func (s *Store) Endpoint(ctx context.Context, id string) (model.Endpoint, error) {
	return one[model.Endpoint](ctx, s, "SELECT doc FROM endpoints WHERE id = ?", id)
}

// Inventory returns every record of a network, for reconciliation.
func (s *Store) Inventory(ctx context.Context, networkID string) (registry.Inventory, error) {
	var inv registry.Inventory
	var err error
	if inv.Devices, err = many[model.Device](ctx, s, "SELECT doc FROM devices WHERE network_id = ? ORDER BY rowid", networkID); err != nil {
		return inv, err
	}
	if inv.Services, err = many[model.Service](ctx, s, "SELECT doc FROM services WHERE network_id = ? ORDER BY rowid", networkID); err != nil {
		return inv, err
	}
	inv.Endpoints, err = many[model.Endpoint](ctx, s, "SELECT doc FROM endpoints WHERE network_id = ? ORDER BY rowid", networkID)
	return inv, err
}

func note(ctx context.Context, tx *sql.Tx, at time.Time, subject, action, detail string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO annotations(at, subject, action, detail) VALUES(?,?,?,?)", at.UnixNano(), subject, action, detail)
	return err
}

// AnnotateDevice sets the user's label and review mark.
func (s *Store) AnnotateDevice(ctx context.Context, id, label string, reviewed bool, at time.Time) error {
	if err := s.room(ctx, 4096); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		var addr, mac string
		err := tx.QueryRowContext(ctx, "SELECT doc ->> '$.address', coalesce(doc ->> '$.mac', '') FROM devices WHERE id = ?", id).Scan(&addr, &mac)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if err := affected(tx.ExecContext(ctx, "UPDATE devices SET doc = json_set(doc, '$.label', ?, '$.reviewed', json(?)), search = ? WHERE id = ?",
			label, fmt.Sprint(reviewed), searchText(addr, mac, label), id)); err != nil {
			return err
		}
		return note(ctx, tx, at, "device:"+id, "label", fmt.Sprintf("label %q, reviewed %v", label, reviewed))
	})
}

// ReviewService sets the user's review mark of a service.
func (s *Store) ReviewService(ctx context.Context, id string, reviewed bool, at time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, "UPDATE services SET doc = json_set(doc, '$.reviewed', json(?)) WHERE id = ?", fmt.Sprint(reviewed), id)); err != nil {
			return err
		}
		return note(ctx, tx, at, "service:"+id, "review", fmt.Sprintf("reviewed %v", reviewed))
	})
}

// UpsertApplication stores the user's description of an application. Links
// are changed only by Link and Unlink.
func (s *Store) UpsertApplication(ctx context.Context, a model.Application) error {
	if a.ID == "" || a.Name == "" {
		return errors.New("an application needs a name")
	}
	a.Links = nil
	d, err := encode(a)
	if err != nil {
		return err
	}
	if err := s.room(ctx, 2*len(d)+4096); err != nil {
		return err
	}
	at := a.UpdatedAt
	if at.IsZero() {
		at = time.Now()
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO applications(id, sort, search, doc) VALUES(?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET sort=excluded.sort, search=excluded.search, doc=excluded.doc`,
			a.ID, strings.ToLower(a.Name), searchText(a.Name, a.Description, a.Owner, a.Team, strings.Join(a.Tags, " ")), d); err != nil {
			return err
		}
		return note(ctx, tx, at, "application:"+a.ID, "saved", fmt.Sprintf("name %q, owner %q, team %q, tags %q", a.Name, a.Owner, a.Team, a.Tags))
	})
}

// Applications lists applications with their links.
func (s *Store) Applications(ctx context.Context, q model.Query) (model.Page[model.Application], error) {
	var f filter
	if q.PlaceID != "" { // with a page there, or with none anywhere yet
		f.and(`(id NOT IN (SELECT application_id FROM application_links) OR id IN (SELECT l.application_id FROM application_links l
			JOIN endpoints e ON e.id = l.endpoint_id JOIN place_networks p ON p.network_id = e.network_id WHERE p.place_id = ?))`, q.PlaceID)
	}
	p, err := page[model.Application](ctx, s, "applications", "sort, id", q, f)
	if err != nil {
		return p, err
	}
	for i := range p.Items {
		if p.Items[i].Links, err = s.links(ctx, p.Items[i].ID, q.PlaceID); err != nil {
			return p, err
		}
	}
	return p, nil
}

// Application returns one application.
func (s *Store) Application(ctx context.Context, id string) (model.Application, error) {
	a, err := one[model.Application](ctx, s, "SELECT doc FROM applications WHERE id = ?", id)
	if err != nil {
		return a, err
	}
	a.Links, err = s.links(ctx, id, "")
	return a, err
}

func (s *Store) links(ctx context.Context, id, place string) ([]model.ApplicationLink, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT l.endpoint_id, l.environment, l.confirmed_at, l.device_id != coalesce(e.doc ->> '$.device_id', '')
		FROM application_links l JOIN endpoints e ON e.id = l.endpoint_id WHERE l.application_id = ?1
			AND (?2 = '' OR e.network_id IN (SELECT network_id FROM place_networks WHERE place_id = ?2)) ORDER BY l.confirmed_at, l.endpoint_id`, id, place)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ApplicationLink{}
	for rows.Next() {
		var l model.ApplicationLink
		var at int64
		if err := rows.Scan(&l.EndpointID, &l.Environment, &at, &l.NeedsConfirmation); err != nil {
			return nil, err
		}
		l.ConfirmedAt = time.Unix(0, at).UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}

// DeleteApplication removes the user's record. Endpoints and evidence stay.
func (s *Store) DeleteApplication(ctx context.Context, id string, at time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, "DELETE FROM applications WHERE id = ?", id)); err != nil {
			return err
		}
		return note(ctx, tx, at, "application:"+id, "deleted", "")
	})
}

// Link records the user's decision that an endpoint belongs to an
// application. Linking again changes the environment.
func (s *Store) Link(ctx context.Context, appID, endpointID, environment string, at time.Time) error {
	if err := s.room(ctx, 4096); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM applications WHERE id = ?) * (SELECT count(*) FROM endpoints WHERE id = ?)", appID, endpointID).Scan(&n); err != nil {
			return err
		}
		if n != 1 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO application_links(application_id, endpoint_id, device_id, environment, confirmed_at)
			SELECT ?, id, coalesce(doc ->> '$.device_id', ''), ?, ? FROM endpoints WHERE id = ?
			ON CONFLICT DO UPDATE SET device_id = excluded.device_id, environment = excluded.environment, confirmed_at = excluded.confirmed_at`, appID, environment, at.UnixNano(), endpointID); err != nil {
			return err
		}
		return note(ctx, tx, at, "application:"+appID, "linked", fmt.Sprintf("endpoint %s, environment %q", endpointID, environment))
	})
}

// Unlink removes a link and nothing else.
func (s *Store) Unlink(ctx context.Context, appID, endpointID string, at time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, "DELETE FROM application_links WHERE application_id = ? AND endpoint_id = ?", appID, endpointID)); err != nil {
			return err
		}
		return note(ctx, tx, at, "application:"+appID, "unlinked", "endpoint "+endpointID)
	})
}

// Annotations returns the history of the user's statements about a subject.
func (s *Store) Annotations(ctx context.Context, subject string) ([]model.Annotation, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT at, subject, action, detail FROM annotations WHERE subject = ? ORDER BY seq DESC LIMIT 500", subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Annotation{}
	for rows.Next() {
		var a model.Annotation
		var at int64
		if err := rows.Scan(&at, &a.Subject, &a.Action, &a.Detail); err != nil {
			return nil, err
		}
		a.At = time.Unix(0, at).UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

// ErrNameTaken is returned for a name another network has.
var ErrNameTaken = errors.New("another network has this name already")

// NameNetwork sets what the user calls a network that was scanned. An empty
// name removes it. Two networks cannot have the same name, because names tell
// them apart.
func (s *Store) NameNetwork(ctx context.Context, id, name string, at time.Time) error {
	if err := s.room(ctx, 4096); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM (SELECT 1 FROM runs WHERE network_id = ?1 AND source = 'native' LIMIT 1)", id).Scan(&n); err != nil {
			return err
		} else if n == 0 || id == "" {
			return ErrNotFound
		}
		names, err := networkNames(ctx, tx)
		if err != nil {
			return err
		}
		for other, n := range names {
			if other != id && name != "" && strings.EqualFold(n, name) {
				return ErrNameTaken
			}
		}
		q := "INSERT INTO networks(id, name) VALUES(?1, ?2) ON CONFLICT(id) DO UPDATE SET name = excluded.name"
		if name == "" {
			q = "DELETE FROM networks WHERE id = ?1 AND ?2 = ''"
		}
		if _, err := tx.ExecContext(ctx, q, id, name); err != nil {
			return err
		}
		return note(ctx, tx, at, "network:"+id, "name", fmt.Sprintf("name %q", name))
	})
}

// NetworkNames returns the names the user gave, by network ID.
func (s *Store) NetworkNames(ctx context.Context) (map[string]string, error) {
	return networkNames(ctx, s.db)
}

func networkNames(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, name FROM networks")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

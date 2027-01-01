package app

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/storage"
)

// placeError marks what the user can correct about a place.
func placeError(err error) error {
	for _, e := range []error{storage.ErrPlaceTaken, storage.ErrPlaceFull, storage.ErrPlaced, storage.ErrNotImport} {
		if errors.Is(err, e) {
			return Inputf("%s", e.Error())
		}
	}
	return err
}

// latest returns the newest live run of every network of a place, or of all.
func (a *App) latest(ctx context.Context, place string) ([]model.Run, error) {
	runs, err := a.Store.LatestRuns(ctx)
	if err != nil || place == "" {
		return runs, err
	}
	all, err := a.Store.Places(ctx)
	i := slices.IndexFunc(all, func(p model.Place) bool { return p.ID == place })
	if err != nil || i < 0 {
		return nil, err
	}
	return slices.DeleteFunc(runs, func(r model.Run) bool {
		return !slices.ContainsFunc(all[i].Networks, func(n model.PlaceNetwork) bool { return n.ID == r.NetworkID })
	}), nil
}

// Places lists the places with their networks, and the networks this computer
// is on now. It sends nothing.
func (a *App) Places(ctx context.Context) ([]model.Place, []model.Here, error) {
	places, err := a.Store.Places(ctx)
	if err != nil {
		return nil, nil, err
	}
	nets, err := a.Networks(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	here, err := a.policy.Here(ctx)
	if err != nil {
		here = []model.Here{} // the places can be shown all the same
	}
	for i := range places {
		p := &places[i]
		for j := range p.Networks {
			n := &p.Networks[j]
			if k := slices.IndexFunc(nets, func(x Network) bool { return x.ID == n.ID }); k >= 0 {
				n.Name, n.Identity, n.LastRunAt = nets[k].Name, nets[k].Identity, nets[k].LastRunAt
			}
			if n.LastRunAt.After(p.LastRunAt) {
				p.LastRunAt = n.LastRunAt
			}
			for k := range here {
				if here[k].NetworkID == n.ID {
					here[k].PlaceID, p.Connected = p.ID, true
				}
			}
		}
	}
	return places, here, nil
}

// PlaceID finds a place by its name or the beginning of its ID.
func (a *App) PlaceID(ctx context.Context, s string) (string, error) {
	all, err := a.Store.Places(ctx)
	if err != nil {
		return "", err
	}
	found := ""
	for _, p := range all {
		if s != "" && (p.ID == s || strings.EqualFold(p.Name, s)) {
			return p.ID, nil
		}
		if s != "" && strings.HasPrefix(p.ID, s) {
			if found != "" {
				return "", Inputf("%q fits more than one place", s)
			}
			found = p.ID
		}
	}
	if found == "" {
		return "", Inputf("there is no place %q; see: netra place list", s)
	}
	return found, nil
}

// ChoosePlace makes a choice of what the user typed: a place there is, or
// else the name of a new one.
func (a *App) ChoosePlace(ctx context.Context, s string) model.PlaceChoice {
	if s == "" {
		return model.PlaceChoice{}
	}
	if id, err := a.PlaceID(ctx, s); err == nil {
		return model.PlaceChoice{ID: id}
	}
	return model.PlaceChoice{Name: s}
}

// NamePlace changes the name of a place.
func (a *App) NamePlace(ctx context.Context, id, name string) error {
	name, err := clean("name", name, 60, false)
	if err != nil {
		return err
	}
	return placeError(a.Store.NamePlace(ctx, id, name, a.Now().UTC()))
}

// RemovePlace removes a place that holds nothing.
func (a *App) RemovePlace(ctx context.Context, id string) error {
	return placeError(a.Store.RemovePlace(ctx, id, a.Now().UTC()))
}

// MoveNetwork puts a network with all its records in another place.
func (a *App) MoveNetwork(ctx context.Context, id string, c model.PlaceChoice) error {
	if c.ID == "" {
		var err error
		if c.Name, err = clean("name of the place", c.Name, 60, false); err != nil {
			return err
		}
	}
	return placeError(a.Store.MoveNetwork(ctx, id, c, a.Now().UTC()))
}

// MoveImport puts an imported run in a place.
func (a *App) MoveImport(ctx context.Context, runID, place string) error {
	return placeError(a.Store.MoveImport(ctx, runID, place, a.Now().UTC()))
}

package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/registry"
	"github.com/n0bra1nce11/Netra/internal/storage"
)

// InputError marks text or values the user has to correct.
type InputError struct{ msg string }

func (e *InputError) Error() string { return e.msg }

// asInput marks an error as the user's to correct, unless it is a refusal.
func asInput(err error) error {
	if err == nil || errors.Is(err, policy.ErrDenied) || errors.Is(err, context.Canceled) {
		return err
	}
	return &InputError{err.Error()}
}

// Inputf returns an InputError.
func Inputf(format string, a ...any) error { return &InputError{fmt.Sprintf(format, a...)} }

// clean checks a line of text the user entered.
func clean(name, s string, limit int, empty bool) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "" && !empty:
		return s, Inputf("the %s is missing", name)
	case len(s) > limit:
		return s, Inputf("the %s is longer than %d bytes", name, limit)
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }):
		return s, Inputf("the %s has characters that cannot be shown", name)
	}
	return s, nil
}

// Runs lists runs.
func (a *App) Runs(ctx context.Context, q model.Query) (model.Page[model.Run], error) {
	return a.Store.Runs(ctx, q)
}

// Run returns one run.
func (a *App) Run(ctx context.Context, id string) (model.Run, error) { return a.Store.Run(ctx, id) }

// Observations returns the evidence of a run.
func (a *App) Observations(ctx context.Context, runID string) ([]model.Observation, error) {
	return a.Store.Observations(ctx, runID)
}

// DeleteRun removes a run and its evidence.
func (a *App) DeleteRun(ctx context.Context, id string) error { return a.Store.DeleteRun(ctx, id) }

// Prune removes runs older than age.
func (a *App) Prune(ctx context.Context, age time.Duration) (int, error) {
	if age < 24*time.Hour {
		return 0, Inputf("the age must be at least one day")
	}
	return a.Store.DeleteRunsBefore(ctx, a.Now().Add(-age))
}

// SetBaseline makes a run the reference of its network.
func (a *App) SetBaseline(ctx context.Context, runID string) error {
	return a.Store.SetBaseline(ctx, runID)
}

// ClearBaseline removes the reference of a network, with the findings about
// differences from it.
func (a *App) ClearBaseline(ctx context.Context, networkID string) error {
	return a.Store.ClearBaseline(ctx, networkID)
}

// Baselines returns the reference run of each network that has one.
func (a *App) Baselines(ctx context.Context) (map[string]string, error) {
	return a.Store.Baselines(ctx)
}

// Device returns one device.
func (a *App) Device(ctx context.Context, id string) (model.Device, error) {
	return a.Store.Device(ctx, id)
}

// Service returns one service.
func (a *App) Service(ctx context.Context, id string) (model.Service, error) {
	return a.Store.Service(ctx, id)
}

// Endpoint returns one web endpoint.
func (a *App) Endpoint(ctx context.Context, id string) (model.Endpoint, error) {
	return a.Store.Endpoint(ctx, id)
}

// Devices lists devices.
func (a *App) Devices(ctx context.Context, q model.Query) (model.Page[model.Device], error) {
	return a.Store.Devices(ctx, q)
}

// Services lists services.
func (a *App) Services(ctx context.Context, q model.Query) (model.Page[model.Service], error) {
	return a.Store.Services(ctx, q)
}

// Endpoints lists web endpoints.
func (a *App) Endpoints(ctx context.Context, q model.Query) (model.Page[model.Endpoint], error) {
	return a.Store.Endpoints(ctx, q)
}

// Applications lists applications.
func (a *App) Applications(ctx context.Context, q model.Query) (model.Page[model.Application], error) {
	return a.Store.Applications(ctx, q)
}

// Application returns one application.
func (a *App) Application(ctx context.Context, id string) (model.Application, error) {
	return a.Store.Application(ctx, id)
}

// Changes lists changes.
func (a *App) Changes(ctx context.Context, q model.Query) (model.Page[model.Change], error) {
	return a.Store.Changes(ctx, q)
}

// Findings lists findings.
func (a *App) Findings(ctx context.Context, q model.Query) (model.Page[model.Finding], error) {
	return a.Store.Findings(ctx, q)
}

// Acknowledge marks a change or finding as seen.
func (a *App) Acknowledge(ctx context.Context, kind, id string) error {
	return a.Store.Acknowledge(ctx, kind, id)
}

// AnnotateDevice stores the user's label and review mark.
func (a *App) AnnotateDevice(ctx context.Context, id, label string, reviewed bool) error {
	label, err := clean("label", label, 100, true)
	if err != nil {
		return err
	}
	return a.Store.AnnotateDevice(ctx, id, label, reviewed, a.Now().UTC())
}

// ReviewService stores the user's review mark.
func (a *App) ReviewService(ctx context.Context, id string, reviewed bool) error {
	return a.Store.ReviewService(ctx, id, reviewed, a.Now().UTC())
}

// SaveApplication creates or changes an application record.
func (a *App) SaveApplication(ctx context.Context, x model.Application) (model.Application, error) {
	var err error
	for _, f := range []struct {
		name  string
		v     *string
		limit int
		empty bool
	}{{"name", &x.Name, 100, false}, {"description", &x.Description, 1000, true}, {"owner", &x.Owner, 100, true}, {"team", &x.Team, 100, true}} {
		if *f.v, err = clean(f.name, *f.v, f.limit, f.empty); err != nil {
			return x, err
		}
	}
	if len(x.Tags) > 20 {
		return x, Inputf("an application can have at most 20 tags")
	}
	tags := []string{}
	for _, t := range x.Tags {
		if t, err = clean("tag", t, 50, false); err != nil {
			return x, err
		}
		tags = append(tags, t)
	}
	slices.Sort(tags)
	x.Tags = slices.Compact(tags)
	now := a.Now().UTC()
	if x.ID == "" {
		x.ID, x.CreatedAt = newID(), now
	} else {
		old, err := a.Store.Application(ctx, x.ID)
		if err != nil {
			return x, err
		}
		x.CreatedAt = old.CreatedAt
	}
	x.UpdatedAt = now
	if err := a.Store.UpsertApplication(ctx, x); err != nil {
		return x, err
	}
	return a.Store.Application(ctx, x.ID)
}

// DeleteApplication removes an application record, not its endpoints.
func (a *App) DeleteApplication(ctx context.Context, id string) error {
	return a.Store.DeleteApplication(ctx, id, a.Now().UTC())
}

// Link records that an endpoint belongs to an application.
func (a *App) Link(ctx context.Context, appID, endpointID, environment string) error {
	environment, err := clean("environment", environment, 50, true)
	if err != nil {
		return err
	}
	return a.Store.Link(ctx, appID, endpointID, environment, a.Now().UTC())
}

// Unlink removes such a record.
func (a *App) Unlink(ctx context.Context, appID, endpointID string) error {
	return a.Store.Unlink(ctx, appID, endpointID, a.Now().UTC())
}

// History returns what the user recorded about a subject, such as
// "application:ID".
func (a *App) History(ctx context.Context, subject string) ([]model.Annotation, error) {
	return a.Store.Annotations(ctx, subject)
}

// all reads every page of a list.
func all[T any](ctx context.Context, q model.Query, get func(context.Context, model.Query) (model.Page[T], error)) (out []T, err error) {
	q.Limit = model.MaxPage
	for {
		q.Offset = len(out)
		p, err := get(ctx, q)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if len(p.Items) == 0 || len(out) >= p.Total {
			return out, nil
		}
	}
}

// Suggestions names endpoints that may belong together and are not in the
// same application already.
func (a *App) Suggestions(ctx context.Context) ([]model.LinkSuggestion, error) {
	ends, err := all(ctx, model.Query{}, a.Store.Endpoints)
	if err != nil {
		return nil, err
	}
	apps, err := all(ctx, model.Query{}, a.Store.Applications)
	if err != nil {
		return nil, err
	}
	out := []model.LinkSuggestion{}
	for _, s := range registry.SuggestLinks(ends) {
		together := slices.ContainsFunc(apps, func(x model.Application) bool {
			return !slices.ContainsFunc(s.EndpointIDs, func(id string) bool {
				return !slices.ContainsFunc(x.Links, func(l model.ApplicationLink) bool { return l.EndpointID == id })
			})
		})
		if !together {
			out = append(out, s)
		}
	}
	return out, nil
}

// TopologyNetwork is one network with what was observed in it. The relations
// are logical: which address was seen through which interface, and what
// answered there. They say nothing about cables or switches.
type TopologyNetwork struct {
	ID        string                `json:"id"`
	Name      string                `json:"name,omitempty"` // the user's
	Identity  model.NetworkIdentity `json:"identity"`
	LastRunAt time.Time             `json:"last_run_at"`
	Devices   []model.Device        `json:"devices"`
	Services  []model.Service       `json:"services"`
	Endpoints []model.Endpoint      `json:"endpoints"`
	Total     int                   `json:"total_devices"`
	// The lists stop at one page; these say how much there is.
	TotalServices  int `json:"total_services"`
	TotalEndpoints int `json:"total_endpoints"`
}

// Topology returns the logical structure of every scanned network.
func (a *App) Topology(ctx context.Context) ([]TopologyNetwork, error) {
	runs, err := a.Store.LatestRuns(ctx)
	if err != nil {
		return nil, err
	}
	names, err := a.Store.NetworkNames(ctx)
	if err != nil {
		return nil, err
	}
	out := []TopologyNetwork{}
	for _, r := range runs {
		q := model.Query{NetworkID: r.NetworkID, Limit: model.MaxPage}
		d, err := a.Store.Devices(ctx, q)
		if err != nil {
			return nil, err
		}
		s, err := a.Store.Services(ctx, q)
		if err != nil {
			return nil, err
		}
		e, err := a.Store.Endpoints(ctx, q)
		if err != nil {
			return nil, err
		}
		out = append(out, TopologyNetwork{ID: r.NetworkID, Name: names[r.NetworkID], Identity: r.Network, LastRunAt: r.StartedAt, Devices: d.Items, Services: s.Items, Endpoints: e.Items, Total: d.Total, TotalServices: s.Total, TotalEndpoints: e.Total})
	}
	return out, nil
}

// Network is a network that was scanned.
type Network struct {
	ID        string                `json:"id"`
	Name      string                `json:"name,omitempty"` // the user's
	Identity  model.NetworkIdentity `json:"identity"`
	LastRunAt time.Time             `json:"last_run_at"`
}

// Networks lists the networks that were scanned, latest first.
func (a *App) Networks(ctx context.Context) ([]Network, error) {
	runs, err := a.Store.LatestRuns(ctx)
	if err != nil {
		return nil, err
	}
	names, err := a.Store.NetworkNames(ctx)
	if err != nil {
		return nil, err
	}
	out := []Network{}
	for _, r := range runs {
		out = append(out, Network{ID: r.NetworkID, Name: names[r.NetworkID], Identity: r.Network, LastRunAt: r.StartedAt})
	}
	return out, nil
}

// NameNetwork stores what the user calls a network. Two networks cannot have
// the same name, because names tell them apart.
func (a *App) NameNetwork(ctx context.Context, id, name string) error {
	name, err := clean("name", name, 60, true)
	if err != nil {
		return err
	}
	names, err := a.Store.NetworkNames(ctx)
	if err != nil {
		return err
	}
	for other, n := range names {
		if other != id && name != "" && strings.EqualFold(n, name) {
			return Inputf("another network has this name already")
		}
	}
	return a.Store.NameNetwork(ctx, id, name, a.Now().UTC())
}

// NetworkID finds a network by its name or the beginning of its ID.
func (a *App) NetworkID(ctx context.Context, s string) (string, error) {
	all, err := a.Networks(ctx)
	if err != nil {
		return "", err
	}
	found := ""
	for _, n := range all {
		if s != "" && (n.ID == s || strings.EqualFold(n.Name, s)) {
			return n.ID, nil
		}
		if s != "" && strings.HasPrefix(n.ID, s) {
			if found != "" {
				return "", Inputf("%q fits more than one network", s)
			}
			found = n.ID
		}
	}
	if found == "" {
		return "", Inputf("there is no scanned network %q; see: netra network list", s)
	}
	return found, nil
}

// SavedSettings returns the settings the next start will use.
func (a *App) SavedSettings() (config.Config, error) {
	return config.Load(filepath.Join(a.Dir, "config.json"))
}

// SaveSettings changes settings from the next start on. Approvals keep the
// limits they were given.
func (a *App) SaveSettings(changes map[string]string) (config.Config, error) {
	c, err := config.Save(filepath.Join(a.Dir, "config.json"), changes)
	if errors.Is(err, config.ErrSetting) {
		return c, Inputf("%s", err.Error())
	}
	return c, err
}

// Usage reports on storage.
func (a *App) Usage(ctx context.Context) (storage.Usage, error) { return a.Store.Usage(ctx) }

// Backup writes a copy of the database to a new file.
func (a *App) Backup(ctx context.Context, path string) error { return a.Store.Backup(ctx, path) }

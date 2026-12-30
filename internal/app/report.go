package app

import (
	"context"
	"errors"
	"slices"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/report"
	"github.com/n0bra1nce11/Netra/internal/rules"
	"github.com/n0bra1nce11/Netra/internal/storage"
	"github.com/n0bra1nce11/Netra/internal/version"
)

const maxReportRuns = 10

// BuildReport collects the evidence of the given runs, showing no more than d
// allows.
func (a *App) BuildReport(ctx context.Context, runIDs []string, d report.Disclosure) (model.Report, error) {
	r := model.Report{SchemaVersion: model.SchemaVersion, GeneratedAt: a.Now().UTC(), Generator: "Netra " + version.Version, Limitations: []string{
		"Only what answered this computer at the time of a run was observed. Firewalls, client isolation and proxies can hide devices and services.",
		"No answer does not show that a device or service is absent, and what was not tested is unknown.",
		"A refused connection can come from a firewall instead of the device.",
		"Names, versions, titles and certificates are what the services said about themselves.",
		"Only the listed TCP ports over IPv4 were tried.",
	}}
	runIDs = slices.Compact(slices.Sorted(slices.Values(runIDs)))
	if len(runIDs) == 0 || len(runIDs) > maxReportRuns {
		return r, Inputf("a report covers from 1 to %d runs", maxReportRuns)
	}
	seen := map[place]bool{}
	for _, id := range runIDs {
		run, err := a.Store.Run(ctx, id)
		if err != nil {
			return r, err
		}
		obs, err := a.Store.Observations(ctx, id)
		if err != nil {
			return r, err
		}
		r.Runs = append(r.Runs, run)
		for _, o := range obs {
			r.Observations = append(r.Observations, model.ReportedFact{RunID: id, Observation: o})
			if run.Source == model.SourceNative {
				seen[place{run.NetworkID, o.Address, o.Port}] = true
			}
		}
		if run.Source != model.SourceNative {
			r.Limitations = append(r.Limitations, "Imported results are what the file says; Netra did not observe them.")
			continue
		}
		ch, err := all(ctx, model.Query{RunID: id}, a.Store.Changes)
		if err != nil {
			return r, err
		}
		r.Changes = append(r.Changes, ch...)
		deviations, err := a.deviations(ctx, run, obs)
		if err != nil {
			return r, err
		}
		for _, f := range rules.Evaluate(ctx, rules.Input{Run: run, Observations: obs, Changes: ch, Baseline: deviations}) {
			old, err := a.Store.Finding(ctx, f.ID)
			if err == nil {
				f.Acknowledged, f.Occurrences = old.Acknowledged && old.Evidence == f.Evidence && old.Level == f.Level, old.Occurrences
			} else if !errors.Is(err, storage.ErrNotFound) {
				return r, err
			}
			r.Findings = append(r.Findings, f)
		}
	}
	slices.SortStableFunc(r.Runs, func(x, y model.Run) int { return x.StartedAt.Compare(y.StartedAt) })
	r.Limitations = slices.Compact(r.Limitations)
	if d.Names {
		if err := a.addApplications(ctx, &r, seen); err != nil {
			return r, err
		}
	}
	return report.Minimize(r, d), ctx.Err()
}

// place is where an endpoint is. Many networks use the same addresses.
type place struct {
	network, address string
	port             uint16
}

// addApplications adds the applications that have an endpoint in the report.
// Imported results belong to no network, so they have no applications.
func (a *App) addApplications(ctx context.Context, r *model.Report, seen map[place]bool) error {
	apps, err := all(ctx, model.Query{}, a.Store.Applications)
	if err != nil {
		return err
	}
	for _, x := range apps {
		for _, l := range x.Links {
			e, err := a.Store.Endpoint(ctx, l.EndpointID)
			if err != nil {
				return err
			}
			if seen[place{e.NetworkID, e.Address, e.Port}] {
				r.Applications = append(r.Applications, x)
				break
			}
		}
	}
	return nil
}

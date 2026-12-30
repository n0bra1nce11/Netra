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
	seen := map[[2]any]bool{}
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
			seen[[2]any{o.Address, o.Port}] = true
		}
		if run.Source != model.SourceNative {
			r.Limitations = append(r.Limitations, "Imported results are what the file says; Netra did not observe them.")
			continue
		}
		ch, err := a.allChanges(ctx, id)
		if err != nil {
			return r, err
		}
		r.Changes = append(r.Changes, ch...)
		for _, f := range rules.Evaluate(ctx, rules.Input{Run: run, Observations: obs, Changes: ch}) {
			old, err := a.Store.Finding(ctx, f.ID)
			if err == nil {
				f.Acknowledged, f.Occurrences = old.Acknowledged, old.Occurrences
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

func (a *App) allChanges(ctx context.Context, runID string) ([]model.Change, error) {
	var out []model.Change
	for {
		p, err := a.Store.Changes(ctx, model.Query{RunID: runID, Limit: model.MaxPage, Offset: len(out)})
		if err != nil {
			return nil, err
		}
		out = append(out, p.Items...)
		if len(p.Items) == 0 || len(out) >= p.Total {
			return out, nil
		}
	}
}

// addApplications adds the applications that have an endpoint in the report.
func (a *App) addApplications(ctx context.Context, r *model.Report, seen map[[2]any]bool) error {
	for offset := 0; ; {
		p, err := a.Store.Applications(ctx, model.Query{Limit: model.MaxPage, Offset: offset})
		if err != nil {
			return err
		}
		for _, x := range p.Items {
			for _, l := range x.Links {
				e, err := a.Store.Endpoint(ctx, l.EndpointID)
				if err != nil {
					return err
				}
				if seen[[2]any{e.Address, e.Port}] {
					r.Applications = append(r.Applications, x)
					break
				}
			}
		}
		if offset += len(p.Items); len(p.Items) == 0 || offset >= p.Total {
			return nil
		}
	}
}

package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/adapter"
	"github.com/n0bra1nce11/Netra/internal/compare"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/registry"
	"github.com/n0bra1nce11/Netra/internal/rules"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
	"github.com/n0bra1nce11/Netra/internal/storage"
)

// saveTime bounds storing a run after it ended, cancelled or not.
const saveTime = 60 * time.Second

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // documented never to happen
	}
	return hex.EncodeToString(b)
}

// Profiles lists the built-in scan profiles.
func (a *App) Profiles() []model.Profile {
	return []model.Profile{
		{Name: "standard", Description: "Common infrastructure, web and development ports", Methods: model.ActiveMethods, Budget: a.Config.Budget,
			Ports: []uint16{21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 1883, 3000, 3306, 3389, 5000, 5173, 5432, 5672, 6379, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9443, 15672, 27017}},
		{Name: "web", Description: "Ports web applications and development servers often use", Methods: model.ActiveMethods, Budget: a.Config.Budget,
			Ports: []uint16{80, 81, 443, 591, 3000, 3001, 4200, 5000, 5001, 5173, 5601, 7001, 8000, 8001, 8008, 8080, 8081, 8088, 8090, 8181, 8443, 8888, 9000, 9001, 9090, 9443, 10443, 18080}},
		{Name: "quick", Description: "A few ports, for a first look", Methods: model.ActiveMethods, Budget: a.Config.Budget,
			Ports: []uint16{22, 80, 443, 3000, 5000, 8000, 8080, 8443}},
	}
}

// Preview computes what a scan would do. It sends nothing.
func (a *App) Preview(ctx context.Context, s model.Scope, p model.Profile) (model.Plan, error) {
	plan, err := a.policy.Preview(ctx, s, p)
	return plan, asInput(err)
}

// Approve records the user's approval of exactly the plan they were shown:
// digest is the previewed plan's. in says to which place the network belongs, if
// it has none yet.
func (a *App) Approve(ctx context.Context, s model.Scope, p model.Profile, digest string, ack model.Acknowledgement, in model.PlaceChoice) (model.Approval, error) {
	for _, f := range []struct {
		name, v string
	}{{"name", ack.By}, {"reference", ack.Reference}, {"scope name", s.Name}} {
		if _, err := clean(f.name, f.v, 200, true); err != nil {
			return model.Approval{}, err
		}
	}
	if in.Name != "" {
		var err error
		if in.Name, err = clean("name of the place", in.Name, 60, false); err != nil {
			return model.Approval{}, err
		}
	}
	plan, err := a.Preview(ctx, s, p)
	if err != nil {
		return model.Approval{}, err
	}
	if plan.Digest != digest {
		return model.Approval{}, fmt.Errorf("%w: the plan differs from the one that was previewed; preview it again", policy.ErrDenied)
	}
	ap, err := a.policy.Authorize(plan, ack)
	if err != nil {
		return model.Approval{}, asInput(err)
	}
	return ap, placeError(a.Store.SaveApprovalIn(ctx, ap, in))
}

// Approvals lists recorded approvals, of all places if place is empty.
func (a *App) Approvals(ctx context.Context, place string) ([]model.Approval, error) {
	return a.Store.Approvals(ctx, place)
}

// Approval returns one approval.
func (a *App) Approval(ctx context.Context, id string) (model.Approval, error) {
	return a.Store.Approval(ctx, id)
}

// Revoke withdraws an approval, stops what runs under it and pauses its
// schedules.
func (a *App) Revoke(ctx context.Context, id string) error {
	if err := a.Store.RevokeApproval(ctx, id); err != nil {
		return err
	}
	var errs []error
	for _, j := range a.jobs.List() {
		if j.ApprovalID == id && !j.State.Done() {
			_ = a.jobs.Cancel(j.ID) // it may have ended by itself
		}
	}
	all, err := a.Store.Schedules(ctx)
	errs = append(errs, err)
	for _, s := range all {
		if s.ApprovalID == id && s.State == model.ScheduleEnabled {
			errs = append(errs, a.sched.Pause(ctx, s.ID, "the approval was revoked"))
		}
	}
	return errors.Join(errs...)
}

// StartScan runs an approved scan as a job of this process.
func (a *App) StartScan(ctx context.Context, approvalID string) (model.Job, error) {
	ap, err := a.ready(ctx, approvalID)
	if err != nil {
		return model.Job{}, err
	}
	return a.startJob(ap, "")
}

func (a *App) startJob(ap model.Approval, scheduleID string) (model.Job, error) {
	j, _, err := a.scanJob(context.Background(), ap, scheduleID)
	return j, err
}

type outcome struct {
	run model.Run
	err error
}

// scanJob starts a job that also stops when parent does. Its outcome is sent
// once.
func (a *App) scanJob(parent context.Context, ap model.Approval, scheduleID string) (model.Job, <-chan outcome, error) {
	kind := "scan"
	if scheduleID != "" {
		kind = "scheduled scan"
	}
	result := make(chan outcome, 1)
	j, err := a.jobs.Start(kind,
		func(j *model.Job) {
			j.ApprovalID, j.ScheduleID, j.NetworkID, j.Planned = ap.ID, scheduleID, ap.Plan.NetworkID, ap.Plan.Estimate.ConnectAttempts
		},
		func(ctx context.Context, update func(func(*model.Job))) (err error) {
			var run model.Run
			defer func() { result <- outcome{run, err} }()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			stop := context.AfterFunc(parent, cancel)
			defer stop()
			run, err = a.scan(ctx, ap, scheduleID, func(p model.Job) {
				update(func(j *model.Job) { j.Attempted, j.Found = p.Attempted, p.Found })
			})
			update(func(j *model.Job) {
				j.RunID = run.ID
				if run.State == model.JobPartial {
					j.State = model.JobPartial
				}
			})
			return err
		})
	return j, result, err
}

// scheduled is the scheduler's way to run a scan.
func (a *App) scheduled(ctx context.Context, s model.Schedule, ap model.Approval) (model.Run, error) {
	if err := a.policy.Confirm(ctx, ap); err != nil {
		return model.Run{}, err
	}
	_, result, err := a.scanJob(ctx, ap, s.ID)
	if err != nil {
		return model.Run{}, err
	}
	o := <-result
	return o.run, o.err
}

// RunScan runs an approved scan and waits for it. The run is returned next
// to an error if there is one to show.
func (a *App) RunScan(ctx context.Context, approvalID, scheduleID string, progress func(model.Job)) (model.Run, error) {
	ap, err := a.ready(ctx, approvalID)
	if err != nil {
		return model.Run{}, err
	}
	return a.scan(ctx, ap, scheduleID, progress)
}

// ready loads an approval as it is recorded now and checks it.
func (a *App) ready(ctx context.Context, id string) (model.Approval, error) {
	ap, err := a.Store.Approval(ctx, id)
	if err != nil {
		return ap, fmt.Errorf("approval: %w", err)
	}
	return ap, a.policy.Confirm(ctx, ap)
}

func (a *App) scan(ctx context.Context, ap model.Approval, scheduleID string, progress func(model.Job)) (model.Run, error) {
	release, err := a.own()
	if err != nil {
		return model.Run{}, err
	}
	defer release()
	if u, err := a.Store.Usage(ctx); err != nil {
		return model.Run{}, err
	} else if u.UsedBytes >= u.LimitBytes {
		return model.Run{}, storage.ErrFull // rather than lose the result later
	}
	run := model.Run{SchemaVersion: model.SchemaVersion, ID: newID(), Source: model.SourceNative, StartedAt: a.Now().UTC(), NetworkID: ap.Plan.NetworkID,
		Network: ap.Plan.Network, ScopeName: ap.Plan.Name, Profile: ap.Plan.Profile, ApprovalID: ap.ID, ScheduleID: scheduleID}
	var obs []model.Observation
	dropped := 0
	cov, serr := a.engine.Scan(ctx, ap, func(o model.Observation) error {
		// One answer that cannot be stored must not cost the others.
		o = sanitize.Observation(o)
		if model.ValidateObservation(o) != nil {
			dropped++
			return nil
		}
		obs = append(obs, o)
		return nil
	}, func(attempted, open int) {
		if progress != nil {
			progress(model.Job{State: model.JobRunning, Planned: ap.Plan.Estimate.ConnectAttempts, Attempted: attempted, Found: open})
		}
	})
	if serr != nil && cov.Attempted == 0 && len(obs) == 0 {
		return model.Run{}, serr // nothing was learnt; there is no run to keep
	}
	if dropped > 0 {
		cov.Truncated = true
		cov.Reason = strings.TrimPrefix(cov.Reason+"; ", "; ") + fmt.Sprintf("%d answers could not be recorded", dropped)
	}
	run.FinishedAt, run.Coverage = a.Now().UTC(), cov
	switch {
	case errors.Is(serr, context.Canceled):
		run.State = model.JobCancelled
	case serr != nil:
		run.State = model.JobPartial
		run.Error, _ = sanitize.Text(serr.Error())
	case !cov.Complete():
		run.State = model.JobPartial
	default:
		run.State = model.JobCompleted
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTime)
	defer cancel()
	if err := a.save(sctx, &run, obs, ""); err != nil {
		return model.Run{}, fmt.Errorf("the scan ran, but its result could not be stored: %w", errors.Join(err, serr))
	}
	return run, serr
}

// save derives inventory, changes and findings from a run and stores them
// with it.
func (a *App) save(ctx context.Context, r *model.Run, obs []model.Observation, place string) error {
	a.inventory.Lock()
	defer a.inventory.Unlock()
	r.Observations = len(obs)
	run := *r
	in := storage.Scan{Observations: obs, Coverage: run.Coverage, PlaceID: place}
	if run.Source == model.SourceNative {
		inv, err := a.Store.Inventory(ctx, run.NetworkID)
		if err != nil {
			return err
		}
		inv = registry.Apply(inv, run, obs)
		in.Devices, in.Services, in.Endpoints = inv.Devices, inv.Services, inv.Endpoints
		prev, err := a.previous(ctx, run)
		if err != nil {
			return err
		}
		if prev.ID != "" {
			r.ComparedWith = prev.ID
			if in.Changes, err = a.diff(ctx, prev, run, obs); err != nil {
				return err
			}
		}
		base, err := a.Store.Baseline(ctx, run.NetworkID)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			return err
		}
		based := err == nil && base.Coverage.CanCompare(run.Coverage)
		var deviations []model.Change
		if based {
			if deviations, err = a.diff(ctx, base, run, obs); err != nil {
				return err
			}
		}
		in.Findings = rules.Evaluate(ctx, rules.Input{Run: run, Observations: obs, Changes: in.Changes, Baseline: deviations})
		found := map[string]bool{}
		for i := range in.Findings {
			f := &in.Findings[i]
			f.DeviceID, found[f.ID] = inv.Holder(run.NetworkID, f.Address), true
		}
		old, err := a.Store.CurrentFindings(ctx, run.NetworkID)
		if err != nil {
			return err
		}
		for _, f := range old {
			if !found[f.ID] && rules.OutOfDate(run, f, based) {
				in.OutOfDate = append(in.OutOfDate, f.ID)
			}
		}
	}
	in.Run = *r
	return a.Store.SaveScan(ctx, in)
}

// previous returns the run to compare a new one with: the latest that asked
// everything the new one asked, or else the latest that has anything in
// common with it. Other scopes and interrupted runs must not hide a change.
// The result has no ID if there is none.
func (a *App) previous(ctx context.Context, run model.Run) (model.Run, error) {
	all, err := a.Store.EarlierRuns(ctx, run)
	if err != nil {
		return model.Run{}, err
	}
	for _, r := range all {
		if r.Coverage.Covers(run.Coverage) {
			return r, nil
		}
	}
	for _, r := range all {
		if r.Coverage.CanCompare(run.Coverage) {
			return r, nil
		}
	}
	return model.Run{}, nil
}

// deviations lists how a run differs from the baseline the user has set now,
// if that is an earlier run which can be compared with it.
func (a *App) deviations(ctx context.Context, run model.Run, obs []model.Observation) ([]model.Change, error) {
	base, err := a.Store.Baseline(ctx, run.NetworkID)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !base.StartedAt.Before(run.StartedAt) || !base.Coverage.CanCompare(run.Coverage) {
		return nil, nil
	}
	return a.diff(ctx, base, run, obs)
}

// diff compares a new run with a stored one.
func (a *App) diff(ctx context.Context, before, run model.Run, obs []model.Observation) ([]model.Change, error) {
	prior, err := a.Store.Observations(ctx, before.ID)
	if err != nil {
		return nil, err
	}
	return compare.Compare(before, run, prior, obs)
}

// Import stores the results of an external scanner as a separate run.
func (a *App) Import(ctx context.Context, r io.Reader, place string) (model.Run, error) {
	run, obs, err := adapter.Import(ctx, r, adapter.DefaultLimits())
	if err != nil {
		return model.Run{}, asInput(err)
	}
	if place != "" { // before anything is stored
		if place, err = a.PlaceID(ctx, place); err != nil {
			return model.Run{}, err
		}
	}
	err = a.save(ctx, &run, obs, place)
	return run, err
}

// Compare lists the differences between two stored runs.
func (a *App) Compare(ctx context.Context, beforeID, afterID string) ([]model.Change, error) {
	before, err := a.Store.Run(ctx, beforeID)
	if err != nil {
		return nil, err
	}
	after, err := a.Store.Run(ctx, afterID)
	if err != nil {
		return nil, err
	}
	prior, err := a.Store.Observations(ctx, beforeID)
	if err != nil {
		return nil, err
	}
	current, err := a.Store.Observations(ctx, afterID)
	if err != nil {
		return nil, err
	}
	return compare.Compare(before, after, prior, current)
}

// Package schedule repeats approved scans while the process that owns it
// runs. It starts nothing by itself: time passes only through Tick.
package schedule

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
)

// MaxInterval is the longest time between two runs of a schedule.
const MaxInterval = 30 * 24 * time.Hour

// Store is where schedules and their history live.
type Store interface {
	SaveSchedule(ctx context.Context, s model.Schedule) error
	// UpdateSchedule changes a schedule and fails if it was deleted.
	UpdateSchedule(ctx context.Context, s model.Schedule) error
	Schedule(ctx context.Context, id string) (model.Schedule, error)
	Schedules(ctx context.Context) ([]model.Schedule, error)
	Approval(ctx context.Context, id string) (model.Approval, error)
	AddScheduleEvent(ctx context.Context, e model.ScheduleEvent) error
}

// Runner carries out one scheduled scan and returns when it is over.
type Runner func(ctx context.Context, s model.Schedule, a model.Approval) (model.Run, error)

// Scheduler decides when a schedule is due. At most one scheduled scan runs
// at a time, and runs that could not take place are counted, never queued.
type Scheduler struct {
	store Store
	check func(context.Context, model.Approval) error
	run   Runner
	min   time.Duration

	mu     sync.Mutex // held over every read-modify-write of a schedule
	active string
	cancel context.CancelFunc
	closed bool
	held   map[string]bool // stopped, though storage could not record it
	wg     sync.WaitGroup
}

// New returns a scheduler.
func New(s Store, check func(context.Context, model.Approval) error, run Runner, minInterval time.Duration) *Scheduler {
	return &Scheduler{store: s, check: check, run: run, min: minInterval, held: map[string]bool{}}
}

func (s *Scheduler) event(ctx context.Context, id string, at time.Time, event, detail string) error {
	return s.store.AddScheduleEvent(ctx, model.ScheduleEvent{ScheduleID: id, At: at, Event: event, Detail: detail})
}

// Enable stores a schedule under a valid approval. It is also how a paused
// schedule is confirmed again.
func (s *Scheduler) Enable(ctx context.Context, x model.Schedule, a model.Approval, now time.Time) error {
	if x.Interval < s.min || x.Interval > MaxInterval {
		return fmt.Errorf("the interval must be from %s to %s", s.min, MaxInterval)
	}
	if err := s.check(ctx, a); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x.ApprovalID, x.State, x.Reason, x.NextRunAt = a.ID, model.ScheduleEnabled, "", now.Add(x.Interval)
	if x.CreatedAt.IsZero() {
		x.CreatedAt = now
	}
	if err := s.store.SaveSchedule(ctx, x); err != nil {
		return err
	}
	delete(s.held, x.ID)
	return s.event(ctx, x.ID, now, "enabled", fmt.Sprintf("every %d minutes", x.Interval/time.Minute))
}

// Disable stops a schedule and its run in progress.
func (s *Scheduler) Disable(ctx context.Context, id string) error {
	return s.halt(ctx, id, model.ScheduleDisabled, "")
}

// Pause stops a schedule until the user confirms it again.
func (s *Scheduler) Pause(ctx context.Context, id, reason string) error {
	return s.halt(ctx, id, model.SchedulePaused, reason)
}

func (s *Scheduler) halt(ctx context.Context, id string, state model.ScheduleState, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Stopping comes first and does not depend on storage.
	s.held[id] = true
	if s.active == id {
		s.cancel()
	}
	x, err := s.store.Schedule(ctx, id)
	if err != nil {
		return err
	}
	x.State, x.Reason, x.NextRunAt = state, reason, time.Time{}
	if err := s.store.UpdateSchedule(ctx, x); err != nil {
		return fmt.Errorf("it is stopped until Netra restarts, but that could not be stored: %w", err)
	}
	delete(s.held, id)
	return s.event(ctx, id, time.Now().UTC(), string(state), reason)
}

// Tick starts what is due at the given time.
func (s *Scheduler) Tick(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	all, err := s.store.Schedules(ctx)
	if err != nil {
		return err
	}
	slices.SortFunc(all, func(a, b model.Schedule) int { return a.NextRunAt.Compare(b.NextRunAt) })
	var errs []error
	for _, x := range all {
		if x.State != model.ScheduleEnabled || x.NextRunAt.IsZero() || s.held[x.ID] {
			continue
		}
		if x.NextRunAt.Sub(now) > x.Interval { // it would wait for a clock that was wrong
			x.NextRunAt = now.Add(x.Interval)
			errs = append(errs, s.store.UpdateSchedule(ctx, x), s.event(ctx, x.ID, now, "clock", "the clock was set back; the next run was moved"))
		}
		if now.Before(x.NextRunAt) {
			continue
		}
		if s.active != "" && s.active != x.ID {
			continue // still due when the other run is over
		}
		// Turns that went by while nobody was here, or while this schedule's
		// own run was still going, are gone.
		late := int(now.Sub(x.NextRunAt) / x.Interval)
		if s.active == x.ID {
			late++
		}
		x.NextRunAt = x.NextRunAt.Add(time.Duration(int(now.Sub(x.NextRunAt)/x.Interval)+1) * x.Interval)
		if late > 0 {
			x.Missed += late
			errs = append(errs, s.event(ctx, x.ID, now, "missed", fmt.Sprintf("%d runs did not take place", late)))
		}
		if s.active == x.ID {
			errs = append(errs, s.store.UpdateSchedule(ctx, x))
			continue
		}
		x.LastRunAt = now
		if err := s.store.UpdateSchedule(ctx, x); err != nil {
			errs = append(errs, err)
			continue
		}
		rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		s.active, s.cancel = x.ID, cancel
		s.wg.Add(1)
		go s.carryOut(rctx, cancel, x)
	}
	return errors.Join(errs...)
}

func (s *Scheduler) carryOut(ctx context.Context, cancel context.CancelFunc, x model.Schedule) {
	defer s.wg.Done()
	defer cancel()
	var run model.Run
	a, err := s.store.Approval(ctx, x.ApprovalID)
	if err != nil {
		err = fmt.Errorf("%w: its approval is missing", policy.ErrDenied)
	} else {
		run, err = s.run(ctx, x, a)
	}
	ctx = context.WithoutCancel(ctx) // the outcome is recorded even if it is "cancelled"
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = ""
	cur, gerr := s.store.Schedule(ctx, x.ID)
	if gerr != nil {
		return // deleted in the meantime
	}
	event, detail := "", ""
	switch {
	case errors.Is(err, policy.ErrUnconfirmed):
		event, detail = "skipped", err.Error()
		cur.Missed++
	case errors.Is(err, policy.ErrDenied):
		event, detail = "paused", err.Error()
		if cur.State == model.ScheduleEnabled {
			cur.State, cur.Reason, cur.NextRunAt = model.SchedulePaused, err.Error(), time.Time{}
		}
	case errors.Is(err, context.Canceled):
		event = "cancelled"
	case err != nil:
		event, detail = "failed", err.Error()
	default:
		event = string(run.State)
	}
	cur.LastResult = event
	if detail != "" {
		cur.LastResult += ": " + detail
	}
	if run.ID != "" {
		cur.LastRunID = run.ID
	}
	// There is nobody to return an error to; the next tick tries storage again.
	_ = s.store.UpdateSchedule(ctx, cur)
	_ = s.event(ctx, x.ID, time.Now().UTC(), event, detail)
}

// Wait returns when no scheduled run is in progress.
func (s *Scheduler) Wait() { s.wg.Wait() }

// Close cancels the run in progress and starts no more.
func (s *Scheduler) Close() {
	s.mu.Lock()
	s.closed = true
	if s.active != "" {
		s.cancel()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// Interrupt cancels the run in progress and waits for it, but leaves the
// schedules as they are.
func (s *Scheduler) Interrupt() {
	s.mu.Lock()
	if s.active != "" {
		s.cancel()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

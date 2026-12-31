package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/schedule"
	"github.com/n0bra1nce11/Netra/internal/storage"
)

const tickInterval = 10 * time.Second

// StartMonitor begins to run schedules in this process. Only the user's
// request leads here; opening the state directory never does.
func (a *App) StartMonitor(ctx context.Context) error {
	a.mu.Lock()
	running, closed := a.monitor != nil, a.closed
	a.mu.Unlock()
	if closed {
		return errors.New("Netra is stopping")
	}
	if running {
		return nil
	}
	release, err := a.own()
	if err != nil {
		return err
	}
	mctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	a.mu.Lock()
	if a.monitor != nil || a.closed { // someone else was faster
		a.mu.Unlock()
		cancel()
		release()
		return nil
	}
	a.monitor, a.monDone, a.since = cancel, done, a.Now().UTC()
	a.mu.Unlock()
	go func() {
		defer close(done)
		defer release()
		defer a.sched.Interrupt()
		t := time.NewTicker(tickInterval)
		defer t.Stop()
		for {
			// A storage error now is met again at the next tick; the
			// schedules' own records show what did not run.
			_ = a.sched.Tick(mctx, a.Now().UTC())
			select {
			case <-mctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return nil
}

// StopMonitor ends monitoring and the scheduled scan in progress, and returns
// when both have stopped. Scans the user started go on.
func (a *App) StopMonitor() {
	a.mu.Lock()
	cancel, done := a.monitor, a.monDone
	a.monitor, a.since = nil, time.Time{}
	a.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// Schedules lists schedules, of all places if place is empty.
func (a *App) Schedules(ctx context.Context, place string) ([]model.Schedule, error) {
	return a.Store.SchedulesIn(ctx, place)
}

// Schedule returns one schedule.
func (a *App) Schedule(ctx context.Context, id string) (model.Schedule, error) {
	return a.Store.Schedule(ctx, id)
}

// ScheduleEvents returns the history of one schedule, or of all.
func (a *App) ScheduleEvents(ctx context.Context, id, place string) ([]model.ScheduleEvent, error) {
	return a.Store.ScheduleEvents(ctx, id, place)
}

// SaveSchedule creates a schedule, or enables an existing one again under the
// given approval.
func (a *App) SaveSchedule(ctx context.Context, s model.Schedule, approvalID string) (model.Schedule, error) {
	name, err := clean("name", s.Name, 100, false)
	if err != nil {
		return s, err
	}
	next := model.Schedule{ID: newID(), Name: name, Interval: s.Interval}
	if s.ID != "" {
		if next, err = a.Store.Schedule(ctx, s.ID); err != nil {
			return s, err
		}
		next.Name, next.Interval = name, s.Interval
	} else {
		all, err := a.Store.Schedules(ctx)
		if err != nil {
			return s, err
		}
		if len(all) >= 100 {
			return s, Inputf("there are 100 schedules already; delete one first")
		}
	}
	if s.Interval < a.Config.MinInterval || s.Interval > schedule.MaxInterval {
		return s, Inputf("the interval must be from %s to %s", a.Config.MinInterval, schedule.MaxInterval)
	}
	ap, err := a.Store.Approval(ctx, approvalID)
	if err != nil {
		return s, fmt.Errorf("approval: %w", err)
	}
	if first := a.Now().Add(s.Interval); !ap.Revoked && !ap.ExpiresAt.After(first) && ap.ExpiresAt.After(a.Now()) {
		return s, Inputf("the approval ends on %s, before the first scan in %s; approve the scope for longer or choose a shorter interval", ap.ExpiresAt.Local().Format("2006-01-02 at 15:04"), s.Interval)
	}
	if err := a.sched.Enable(ctx, next, ap, a.Now().UTC()); err != nil {
		return s, err
	}
	return a.Store.Schedule(ctx, next.ID)
}

// DisableSchedule stops a schedule and its scan in progress.
func (a *App) DisableSchedule(ctx context.Context, id string) error { return a.sched.Disable(ctx, id) }

// DeleteSchedule disables and removes a schedule.
func (a *App) DeleteSchedule(ctx context.Context, id string) error {
	if err := a.sched.Disable(ctx, id); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	return a.Store.DeleteSchedule(ctx, id)
}

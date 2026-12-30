package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

type update = func(func(*model.Job))

func wait(t *testing.T, m *Manager, id string) model.Job {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	j, err := m.Wait(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestOutcomes(t *testing.T) {
	m := New()
	defer m.Close()
	for want, work := range map[model.JobState]Work{
		model.JobCompleted: func(context.Context, update) error { return nil },
		model.JobFailed:    func(context.Context, update) error { return errors.New("x") },
		model.JobPartial: func(_ context.Context, u update) error {
			u(func(j *model.Job) { j.State = model.JobPartial })
			return nil
		},
	} {
		j, err := m.Start("scan", nil, work)
		if err != nil || j.ID == "" {
			t.Fatal(err)
		}
		if j = wait(t, m, j.ID); j.State != want || j.FinishedAt.IsZero() || (want == model.JobFailed) != (j.Error != "") {
			t.Errorf("%s: %+v", want, j)
		}
	}
	j, _ := m.Start("scan", nil, func(context.Context, update) error { panic("boom") })
	if j = wait(t, m, j.ID); j.State != model.JobFailed {
		t.Errorf("a panic was not contained: %+v", j)
	}
}

func block(ctx context.Context, _ update) error { <-ctx.Done(); return ctx.Err() }

func TestCancelAndClose(t *testing.T) {
	m := New()
	a, _ := m.Start("scan", nil, block)
	b, _ := m.Start("scan", nil, block)
	if err := m.Cancel(a.ID); err != nil {
		t.Fatal(err)
	}
	if j := wait(t, m, a.ID); j.State != model.JobCancelled {
		t.Errorf("%+v", j)
	}
	if j, _ := m.Status(b.ID); j.State != model.JobRunning {
		t.Errorf("another job was cancelled: %+v", j)
	}
	if err := m.Cancel(a.ID); !errors.Is(err, ErrDone) {
		t.Errorf("%v", err)
	}
	if err := m.Cancel("absent"); !errors.Is(err, ErrUnknown) {
		t.Errorf("%v", err)
	}
	m.Close()
	if j, _ := m.Status(b.ID); j.State != model.JobCancelled {
		t.Errorf("Close left a job: %+v", j)
	}
	if _, err := m.Start("scan", nil, block); err == nil {
		t.Error("started after Close")
	}
}

func TestBounded(t *testing.T) {
	m := New()
	defer m.Close()
	for range MaxRunning {
		if _, err := m.Start("scan", nil, block); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Start("scan", nil, block); !errors.Is(err, ErrBusy) {
		t.Errorf("%v", err)
	}
	n := New()
	defer n.Close()
	for range keep + 20 {
		j, err := n.Start("scan", nil, func(context.Context, update) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		wait(t, n, j.ID)
	}
	if k := len(n.List()); k > keep {
		t.Errorf("%d finished jobs kept", k)
	}
}

func TestChangedSignals(t *testing.T) {
	m := New()
	defer m.Close()
	c, stop := m.Changed()
	defer stop()
	j, _ := m.Start("scan", nil, func(_ context.Context, u update) error { u(func(j *model.Job) { j.Attempted = 3 }); return nil })
	for {
		select {
		case <-c:
			if s, _ := m.Status(j.ID); s.State.Done() {
				return
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the end of the job was not signalled")
		}
	}
}

package schedule

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
)

var t0 = time.Unix(1800000000, 0).UTC()

type mem struct {
	mu     sync.Mutex
	s      map[string]model.Schedule
	a      map[string]model.Approval
	events []string
	full   bool
}

func (m *mem) SaveSchedule(_ context.Context, s model.Schedule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s[s.ID] = s
	return nil
}
func (m *mem) UpdateSchedule(ctx context.Context, s model.Schedule) error {
	if m.full {
		return errors.New("full")
	}
	if _, err := m.Schedule(ctx, s.ID); err != nil {
		return err
	}
	return m.SaveSchedule(ctx, s)
}
func (m *mem) Schedule(_ context.Context, id string) (model.Schedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.s[id]
	if !ok {
		return s, errors.New("not found")
	}
	return s, nil
}
func (m *mem) Schedules(context.Context) (out []model.Schedule, _ error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.s {
		out = append(out, s)
	}
	return out, nil
}
func (m *mem) Approval(_ context.Context, id string) (model.Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.a[id]
	if !ok {
		return a, errors.New("not found")
	}
	return a, nil
}
func (m *mem) AddScheduleEvent(_ context.Context, e model.ScheduleEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e.Event)
	return nil
}
func (m *mem) log() string { m.mu.Lock(); defer m.mu.Unlock(); return strings.Join(m.events, " ") }

type rig struct {
	*Scheduler
	mem   *mem
	runs  chan string
	gate  chan error
	check error
}

func setup(t *testing.T) *rig {
	r := &rig{mem: &mem{s: map[string]model.Schedule{}, a: map[string]model.Approval{"a": {ID: "a"}}}, runs: make(chan string, 100), gate: make(chan error, 100)}
	r.Scheduler = New(r.mem, func(context.Context, model.Approval) error { return r.check },
		func(ctx context.Context, s model.Schedule, _ model.Approval) (model.Run, error) {
			r.runs <- s.ID
			select {
			case err := <-r.gate:
				return model.Run{ID: "run", State: model.JobCompleted}, err
			case <-ctx.Done():
				return model.Run{}, ctx.Err()
			}
		}, 15*time.Minute)
	t.Cleanup(r.Close)
	return r
}

func (r *rig) enable(t *testing.T, id string) {
	t.Helper()
	if err := r.Enable(t.Context(), model.Schedule{ID: id, Name: id, Interval: 15 * time.Minute}, r.mem.a["a"], t0); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) tick(t *testing.T, at time.Time) {
	t.Helper()
	if err := r.Tick(t.Context(), at); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) get(id string) model.Schedule {
	s, _ := r.mem.Schedule(context.Background(), id)
	return s
}

func TestMinimum15Minutes(t *testing.T) {
	r := setup(t)
	for _, d := range []time.Duration{0, -time.Hour, time.Minute, 15*time.Minute - 1, 366 * 24 * time.Hour} {
		if err := r.Enable(t.Context(), model.Schedule{ID: "x", Interval: d}, model.Approval{ID: "a"}, t0); err == nil {
			t.Errorf("accepted an interval of %s", d)
		}
	}
	r.check = policy.ErrDenied
	if err := r.Enable(t.Context(), model.Schedule{ID: "x", Interval: time.Hour}, model.Approval{ID: "a"}, t0); !errors.Is(err, policy.ErrDenied) {
		t.Errorf("enabled without a valid approval: %v", err)
	}
}

func TestRunsWhenDue(t *testing.T) {
	r := setup(t)
	r.enable(t, "s")
	r.tick(t, t0.Add(14*time.Minute))
	if len(r.runs) != 0 {
		t.Fatal("ran early")
	}
	r.gate <- nil
	r.tick(t, t0.Add(15*time.Minute))
	r.Wait()
	if s := r.get("s"); len(r.runs) != 1 || s.LastRunID != "run" || s.LastResult != "completed" || !s.NextRunAt.Equal(t0.Add(30*time.Minute)) {
		t.Errorf("%d runs, %+v", len(r.runs), s)
	}
}

func TestNoOverlap(t *testing.T) {
	r := setup(t)
	r.enable(t, "s")
	r.enable(t, "z")
	for i := 1; i <= 4; i++ { // the first run never ends in this time
		r.tick(t, t0.Add(time.Duration(i)*15*time.Minute))
	}
	time.Sleep(20 * time.Millisecond)
	if len(r.runs) != 1 {
		t.Errorf("%d runs at the same time", len(r.runs))
	}
	first := <-r.runs
	if s := r.get(first); s.Missed != 3 {
		t.Errorf("missed runs not recorded: %+v", s)
	}
	r.gate <- nil
	r.Wait()
	r.gate <- nil
	r.tick(t, t0.Add(60*time.Minute+time.Second)) // the other one is still due, once
	r.Wait()
	if len(r.runs) != 1 || <-r.runs == first {
		t.Error("the waiting schedule did not run exactly once")
	}
}

func TestExpiryAndRouteChangePause(t *testing.T) {
	r := setup(t)
	r.enable(t, "s")
	r.gate <- policy.ErrDenied
	r.tick(t, t0.Add(15*time.Minute))
	r.Wait()
	s := r.get("s")
	if s.State != model.SchedulePaused || s.Reason == "" {
		t.Fatalf("%+v", s)
	}
	r.tick(t, t0.Add(300*time.Minute))
	if len(r.runs) != 1 {
		t.Error("a paused schedule ran")
	}
	r.enable(t, "s") // only an explicit confirmation resumes it
	if r.get("s").State != model.ScheduleEnabled {
		t.Error("cannot be enabled again")
	}
}

func TestUnconfirmedSkipsWithoutPause(t *testing.T) {
	r := setup(t)
	r.enable(t, "s")
	r.gate <- policy.ErrUnconfirmed
	r.tick(t, t0.Add(15*time.Minute))
	r.Wait()
	if s := r.get("s"); s.State != model.ScheduleEnabled || s.Missed != 1 || !strings.Contains(r.mem.log(), "skipped") {
		t.Errorf("%+v %s", s, r.mem.log())
	}
}

func TestFailureRecorded(t *testing.T) {
	r := setup(t)
	r.enable(t, "s")
	r.gate <- errors.New("disk is full")
	r.tick(t, t0.Add(15*time.Minute))
	r.Wait()
	if s := r.get("s"); s.State != model.ScheduleEnabled || !strings.Contains(s.LastResult, "disk is full") || !strings.Contains(r.mem.log(), "failed") {
		t.Errorf("%+v %s", s, r.mem.log())
	}
}

func TestDowntimeIsMissedNotQueued(t *testing.T) {
	r := setup(t)
	r.enable(t, "s")
	r.gate <- nil
	r.tick(t, t0.Add(10*time.Hour)) // the computer slept through 39 runs
	r.Wait()
	if s := r.get("s"); len(r.runs) != 1 || s.Missed != 39 || !s.NextRunAt.After(t0.Add(10*time.Hour)) {
		t.Errorf("%d runs, %+v", len(r.runs), s)
	}
}

func TestDisableAndClose(t *testing.T) {
	r := setup(t)
	r.enable(t, "s")
	r.tick(t, t0.Add(15*time.Minute))
	<-r.runs
	if err := r.Disable(t.Context(), "s"); err != nil { // stops the run in progress too
		t.Fatal(err)
	}
	r.Wait()
	if s := r.get("s"); s.State != model.ScheduleDisabled {
		t.Errorf("%+v", s)
	}
	r.tick(t, t0.Add(10*time.Hour))
	if len(r.runs) != 0 {
		t.Error("a disabled schedule ran")
	}
	r.enable(t, "s")
	r.tick(t, t0.Add(20*time.Hour))
	<-r.runs
	done := make(chan struct{})
	go func() { r.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close waited for the run instead of cancelling it")
	}
}

func TestClockSetBack(t *testing.T) {
	r := setup(t)
	r.enable(t, "s")
	r.gate <- nil
	r.tick(t, t0.Add(100*time.Hour)) // the clock was wrong
	r.Wait()
	r.gate <- nil
	r.tick(t, t0.Add(time.Hour)) // and is put right
	r.tick(t, t0.Add(75*time.Minute))
	r.Wait()
	if len(r.runs) != 2 || !strings.Contains(r.mem.log(), "clock") {
		t.Errorf("%d runs, next %s, %s", len(r.runs), r.get("s").NextRunAt.Sub(t0), r.mem.log())
	}
}

func TestStopsThoughStorageFails(t *testing.T) {
	r := setup(t)
	r.enable(t, "s")
	r.tick(t, t0.Add(15*time.Minute))
	<-r.runs
	r.mem.full = true
	if err := r.Disable(t.Context(), "s"); err == nil {
		t.Error("the failure is not reported")
	}
	r.Wait() // cancelled, or this would wait for ever
	r.mem.full = false
	r.tick(t, t0.Add(time.Hour))
	r.Wait()
	if len(r.runs) != 0 {
		t.Error("it ran again after the user stopped it")
	}
}

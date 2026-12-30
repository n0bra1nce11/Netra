// Package jobs owns the work of the running process. Nothing here outlives
// the process, and closing the manager stops everything.
package jobs

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// MaxRunning is the most jobs at a time. They share one network budget.
const MaxRunning = 4

const keep = 50 // finished jobs remembered

// Errors callers distinguish.
var (
	ErrBusy    = errors.New("too many jobs are running")
	ErrUnknown = errors.New("no such job")
	ErrDone    = errors.New("the job has already ended")
	errClosed  = errors.New("Netra is stopping")
)

// Work does a job. It reports progress through update.
type Work func(ctx context.Context, update func(func(*model.Job))) error

type entry struct {
	job    model.Job
	cancel context.CancelFunc
	done   chan struct{}
}

// Manager runs jobs.
type Manager struct {
	mu       sync.Mutex
	jobs     map[string]*entry
	watchers map[chan struct{}]bool
	closed   bool
	wg       sync.WaitGroup
}

// New returns an empty manager.
func New() *Manager { return &Manager{jobs: map[string]*entry{}, watchers: map[chan struct{}]bool{}} }

// Start begins a job. prepare, if not nil, fills in its description.
func (m *Manager) Start(kind string, prepare func(*model.Job), work Work) (model.Job, error) {
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return model.Job{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return model.Job{}, errClosed
	}
	running := 0
	for _, e := range m.jobs {
		if !e.job.State.Done() {
			running++
		}
	}
	if running >= MaxRunning {
		return model.Job{}, ErrBusy
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &entry{cancel: cancel, done: make(chan struct{}),
		job: model.Job{ID: hex.EncodeToString(id), Kind: kind, State: model.JobRunning, StartedAt: time.Now().UTC()}}
	if prepare != nil {
		prepare(&e.job)
	}
	m.jobs[e.job.ID] = e
	m.forget()
	m.signal()
	m.wg.Add(1)
	go m.run(ctx, e, work)
	return e.job, nil
}

func (m *Manager) run(ctx context.Context, e *entry, work Work) {
	defer m.wg.Done()
	defer e.cancel()
	update := func(f func(*model.Job)) {
		m.mu.Lock()
		defer m.mu.Unlock()
		f(&e.job)
		m.signal()
	}
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("internal error: %v", r)
			}
		}()
		return work(ctx, update)
	}()
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case errors.Is(err, context.Canceled):
		e.job.State = model.JobCancelled
	case err != nil:
		e.job.State, e.job.Error = model.JobFailed, err.Error()
	case e.job.State == model.JobRunning:
		e.job.State = model.JobCompleted
	}
	e.job.FinishedAt = time.Now().UTC()
	close(e.done)
	m.signal()
}

// forget drops the oldest finished jobs. The runs they made are in storage.
func (m *Manager) forget() {
	var done []*entry
	for _, e := range m.jobs {
		if e.job.State.Done() {
			done = append(done, e)
		}
	}
	slices.SortFunc(done, func(a, b *entry) int { return a.job.FinishedAt.Compare(b.job.FinishedAt) })
	for len(m.jobs) > keep && len(done) > 0 {
		delete(m.jobs, done[0].job.ID)
		done = done[1:]
	}
}

func (m *Manager) signal() {
	for w := range m.watchers {
		select {
		case w <- struct{}{}:
		default: // a signal is pending already
		}
	}
}

// Changed returns a channel that receives after any job changed, and a
// function to stop it. Several changes may be reported as one.
func (m *Manager) Changed() (<-chan struct{}, func()) {
	c := make(chan struct{}, 1)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.watchers[c] = true
	return c, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.watchers, c)
	}
}

// Status returns a job.
func (m *Manager) Status(id string) (model.Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.jobs[id]; e != nil {
		return e.job, nil
	}
	return model.Job{}, ErrUnknown
}

// List returns the known jobs, newest first.
func (m *Manager) List() []model.Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []model.Job{}
	for _, e := range m.jobs {
		out = append(out, e.job)
	}
	slices.SortFunc(out, func(a, b model.Job) int {
		return cmp.Or(b.StartedAt.Compare(a.StartedAt), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// Cancel asks a job to stop. It does not wait.
func (m *Manager) Cancel(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.jobs[id]
	switch {
	case e == nil:
		return ErrUnknown
	case e.job.State.Done():
		return ErrDone
	}
	e.cancel()
	return nil
}

// Wait returns a job once it has ended.
func (m *Manager) Wait(ctx context.Context, id string) (model.Job, error) {
	m.mu.Lock()
	e := m.jobs[id]
	m.mu.Unlock()
	if e == nil {
		return model.Job{}, ErrUnknown
	}
	select {
	case <-e.done:
		m.mu.Lock()
		defer m.mu.Unlock()
		return e.job, nil
	case <-ctx.Done():
		return model.Job{}, ctx.Err()
	}
}

// Close cancels all jobs and waits for them.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	for _, e := range m.jobs {
		e.cancel()
	}
	m.mu.Unlock()
	m.wg.Wait()
}

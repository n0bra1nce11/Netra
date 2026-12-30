// Package app holds the workflows. The command line, the local API and the
// scheduler all go through it; none of them scans or stores by itself.
package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/n0bra1nce11/Netra/internal/adapter"
	"github.com/n0bra1nce11/Netra/internal/budget"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/discovery"
	"github.com/n0bra1nce11/Netra/internal/jobs"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/platform"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/schedule"
	"github.com/n0bra1nce11/Netra/internal/storage"
	"github.com/n0bra1nce11/Netra/internal/transport"
	"github.com/n0bra1nce11/Netra/internal/version"
)

// ErrOwned means that another Netra process is scanning with the same state.
var ErrOwned = errors.New("another Netra process is scanning or monitoring; use it, or stop it with: netra stop")

// Deps is what an App is made of.
type Deps struct {
	Store  *storage.Store
	Net    platform.Provider
	Config config.Config
	Dial   transport.DialFunc
	Dir    string // the state directory
	Now    func() time.Time
}

// App is one process's instance of Netra.
type App struct {
	Deps
	policy *policy.Policy
	engine *discovery.Engine
	jobs   *jobs.Manager
	sched  *schedule.Scheduler

	inventory sync.Mutex // serialises reading, updating and storing it

	mu      sync.Mutex
	lock    *os.File // the scanning lock, while anyone uses it
	users   int
	monitor context.CancelFunc
	monDone chan struct{}
	since   time.Time
	closed  bool
}

// New returns an App. It starts nothing.
func New(d Deps) *App {
	p := policy.New(d.Net, d.Config, d.Now)
	p.AskRevocation(d.Store.Revoked)
	g := transport.New(p, budget.New(d.Config.Budget), d.Dial)
	a := &App{Deps: d, policy: p, engine: discovery.New(g, d.Net), jobs: jobs.New()}
	a.sched = schedule.New(d.Store, p.Confirm, a.scheduled, d.Config.MinInterval)
	return a
}

// Close cancels all work and closes the store.
func (a *App) Close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	a.mu.Unlock()
	a.StopMonitor()
	a.sched.Close()
	a.jobs.Close()
	a.Store.Close()
}

// own takes the lock that makes this the only scanning process. The limits on
// traffic hold per process, so there must not be two.
func (a *App) own() (release func(), err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.users == 0 {
		f, err := os.OpenFile(filepath.Join(a.Dir, "scan.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil, err
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, ErrOwned
			}
			return nil, err
		}
		a.lock = f
	}
	a.users++
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.users--; a.users == 0 {
				a.lock.Close() // closing releases the lock
			}
		})
	}, nil
}

// Status is the state of this process.
type Status struct {
	SchemaVersion   int           `json:"schema_version"`
	Version         string        `json:"version"`
	PID             int           `json:"pid"`
	Monitoring      bool          `json:"monitoring"`
	MonitoringSince time.Time     `json:"monitoring_since,omitzero"`
	Jobs            []model.Job   `json:"jobs"`
	Storage         storage.Usage `json:"storage"`
	OpenChanges     int           `json:"open_changes"`
	OpenFindings    int           `json:"open_findings"`
	Schedules       int           `json:"schedules_enabled"`
	SchedulesPaused int           `json:"schedules_paused"`
}

// Status reports on this process.
func (a *App) Status(ctx context.Context) (Status, error) {
	s := Status{SchemaVersion: model.SchemaVersion, Version: version.Version, PID: os.Getpid(), Jobs: a.jobs.List()}
	a.mu.Lock()
	s.Monitoring, s.MonitoringSince = a.monitor != nil, a.since
	a.mu.Unlock()
	var err error
	if s.Storage, err = a.Store.Usage(ctx); err != nil {
		return s, err
	}
	if s.OpenChanges, s.OpenFindings, err = a.Store.Unacknowledged(ctx); err != nil {
		return s, err
	}
	all, err := a.Store.Schedules(ctx)
	for _, x := range all {
		switch x.State {
		case model.ScheduleEnabled:
			s.Schedules++
		case model.SchedulePaused:
			s.SchedulesPaused++
		}
	}
	return s, err
}

// Interfaces lists the network interfaces.
func (a *App) Interfaces(ctx context.Context) ([]model.Interface, error) {
	return a.Net.Interfaces(ctx)
}

// Adapter reports on external scanners.
func (a *App) Adapter() adapter.Capability { return adapter.Detect() }

// Job, Jobs, CancelJob, WaitJob and JobsChanged give access to running work.
func (a *App) Job(id string) (model.Job, error) { return a.jobs.Status(id) }

// Jobs lists jobs, newest first.
func (a *App) Jobs() []model.Job { return a.jobs.List() }

// CancelJob stops a job.
func (a *App) CancelJob(id string) error { return a.jobs.Cancel(id) }

// WaitJob waits for the end of a job.
func (a *App) WaitJob(ctx context.Context, id string) (model.Job, error) { return a.jobs.Wait(ctx, id) }

// JobsChanged signals after changes to jobs.
func (a *App) JobsChanged() (<-chan struct{}, func()) { return a.jobs.Changed() }

// CheckResult is one line of Doctor.
type CheckResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Doctor checks this installation. It sends no traffic.
func (a *App) Doctor(ctx context.Context) []CheckResult {
	var out []CheckResult
	add := func(name string, ok bool, format string, v ...any) {
		out = append(out, CheckResult{name, ok, fmt.Sprintf(format, v...)})
	}
	add("privileges", os.Geteuid() != 0, "%s", map[bool]string{true: "running as an ordinary user", false: "running as root, which Netra does not need"}[os.Geteuid() != 0])
	ifs, err := a.Net.Interfaces(ctx)
	usable := 0
	for _, i := range ifs {
		if i.Scannable {
			usable++
		}
	}
	add("interfaces", err == nil && usable > 0, "%d of %d interfaces can be used", usable, len(ifs))
	u, err := a.Store.Usage(ctx)
	add("storage", err == nil && u.UsedBytes < u.LimitBytes*9/10, "%d MiB of %d MiB used in %s", u.UsedBytes>>20, u.LimitBytes>>20, a.Dir)
	release, err := a.own()
	if err == nil {
		release()
		add("scanner", true, "no other process is scanning")
	} else {
		add("scanner", errors.Is(err, ErrOwned), "%v", err)
	}
	c := a.Adapter()
	add("external scanner", true, "nmap installed: %v; import only. %s", c.Installed, c.Reason)
	return out
}

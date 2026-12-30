// Package budget holds the one limiter that every outgoing connection of the
// process passes through, whichever job it belongs to.
package budget

import (
	"context"
	"sync"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// PerTarget is the most simultaneous connections to a single address.
const PerTarget = 4

type target struct {
	slots chan struct{}
	users int
}

// Limiter bounds concurrency and attempt rate.
type Limiter struct {
	slots    chan struct{}
	interval time.Duration

	mu      sync.Mutex
	next    time.Time
	targets map[string]*target
}

// New returns a limiter for the given budget.
func New(b model.Budget) *Limiter {
	return &Limiter{
		slots:    make(chan struct{}, max(b.MaxConcurrent, 1)),
		interval: time.Second / time.Duration(max(b.AttemptsPerSecond, 1)),
		targets:  map[string]*target{},
	}
}

// Acquire waits for a connection slot and for the attempt's turn. The caller
// calls release when the connection is closed or has failed. Attempts are
// evenly spaced: idle time is not saved up for a burst.
func (l *Limiter) Acquire(ctx context.Context, address string) (release func(), err error) {
	l.mu.Lock()
	t := l.targets[address]
	if t == nil {
		t = &target{slots: make(chan struct{}, PerTarget)}
		l.targets[address] = t
	}
	t.users++
	l.mu.Unlock()
	leave := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if t.users--; t.users == 0 {
			delete(l.targets, address)
		}
	}
	// The target's slot comes first, so that attempts queueing for one slow
	// address do not hold the slots others could use.
	if err := take(ctx, t.slots); err != nil {
		leave()
		return nil, err
	}
	if err := take(ctx, l.slots); err != nil {
		<-t.slots
		leave()
		return nil, err
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			<-l.slots
			<-t.slots
			leave()
		})
	}
	if err := l.turn(ctx); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func take(ctx context.Context, slots chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *Limiter) turn(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	at := l.next
	if at.Before(now) {
		at = now
	}
	l.next = at.Add(l.interval)
	l.mu.Unlock()
	wait := at.Sub(now)
	if wait <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

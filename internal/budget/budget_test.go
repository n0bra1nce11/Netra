package budget

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

func limits() model.Budget { return model.Budget{MaxConcurrent: 32, AttemptsPerSecond: 20} }

func TestGlobal32Concurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(limits())
		var now, peak atomic.Int64
		var wg sync.WaitGroup
		for i := range 200 {
			wg.Go(func() {
				release, err := l.Acquire(t.Context(), string(rune('a'+i%50)))
				if err != nil {
					t.Error(err)
					return
				}
				for n := now.Add(1); n > peak.Load(); {
					peak.Store(n)
				}
				time.Sleep(5 * time.Second)
				now.Add(-1)
				release()
				release() // releasing twice must not free a second slot
			})
		}
		wg.Wait()
		if p := peak.Load(); p != 32 {
			t.Errorf("peak concurrency %d, want 32", p)
		}
	})
}

// The clock inside the bubble is synthetic, so the times are exact.
func TestGlobal20AttemptsPerSecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(limits())
		var at []time.Time
		for range 100 {
			release, err := l.Acquire(t.Context(), "x")
			if err != nil {
				t.Fatal(err)
			}
			at = append(at, time.Now())
			release()
		}
		for i := 20; i < len(at); i++ {
			if d := at[i].Sub(at[i-20]); d < time.Second {
				t.Fatalf("attempts %d to %d took %s: more than 20 in a second", i-20, i, d)
			}
		}
		// An idle period must not be saved up for a burst.
		time.Sleep(time.Minute)
		start := time.Now()
		for range 21 {
			r, _ := l.Acquire(t.Context(), "x")
			r()
		}
		if d := time.Since(start); d < time.Second {
			t.Errorf("21 attempts in %s after an idle period", d)
		}
	})
}

func TestCancelledWaitersGiveUpTheirTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(model.Budget{MaxConcurrent: 64, AttemptsPerSecond: 1})
		r, _ := l.Acquire(t.Context(), "x")
		r()
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		for i := range 30 {
			wg.Go(func() { l.Acquire(ctx, string(rune('a'+i))) })
		}
		synctest.Wait()
		cancel()
		wg.Wait()
		start := time.Now()
		if _, err := l.Acquire(t.Context(), "y"); err != nil || time.Since(start) > time.Second {
			t.Errorf("waited %s behind cancelled work: %v", time.Since(start), err)
		}
	})
}

func TestPerTargetLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(limits())
		for range PerTarget {
			if _, err := l.Acquire(t.Context(), "one"); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if _, err := l.Acquire(ctx, "one"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a target got more than %d connections: %v", PerTarget, err)
		}
		if _, err := l.Acquire(t.Context(), "two"); err != nil {
			t.Error(err)
		}
	})
}

func TestCancellationReleases(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(model.Budget{MaxConcurrent: 1, AttemptsPerSecond: 20})
		hold, _ := l.Acquire(t.Context(), "a")
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error)
		go func() { _, err := l.Acquire(ctx, "b"); done <- err }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("%v", err)
		}
		hold()
		for range 3 { // nothing leaked
			r, err := l.Acquire(t.Context(), "b")
			if err != nil {
				t.Fatal(err)
			}
			r()
		}
		if len(l.targets) != 0 {
			t.Errorf("%d targets still counted", len(l.targets))
		}
		// Cancelled while waiting for the rate, the slot must come back too.
		r, _ := l.Acquire(t.Context(), "a")
		r()
		short, stop := context.WithTimeout(t.Context(), time.Millisecond)
		defer stop()
		if _, err := l.Acquire(short, "a"); err == nil {
			t.Error("the rate was not applied")
		}
		if r, err := l.Acquire(t.Context(), "a"); err != nil {
			t.Error(err)
		} else {
			r()
		}
	})
}

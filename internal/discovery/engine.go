// Package discovery works through an approved plan and records what each
// attempt showed, including what was not attempted.
package discovery

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/platform"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/protocol"
	"github.com/n0bra1nce11/Netra/internal/transport"
)

// watchInterval is how often a run looks for a change of network between
// connection attempts. It bounds how long an open connection can outlive the
// approved network.
const watchInterval = time.Second

// Engine runs scans.
type Engine struct {
	g   *transport.Guarded
	net platform.Provider
}

// New returns an engine over the process-wide transport.
func New(g *transport.Guarded, p platform.Provider) *Engine { return &Engine{g: g, net: p} }

var errDeadline = errors.New("the run's time limit was reached")

type attempt struct{ target, port int }

// Scan carries out an approval. emit receives observations one at a time;
// progress, if not nil, receives the number of finished attempts and open
// ports. The coverage is valid whatever the error is: a cancelled run returns
// the context's error, a run that is no longer permitted one that wraps
// policy.ErrDenied, and a run that hit its time limit none.
func (e *Engine) Scan(ctx context.Context, a model.Approval, emit func(model.Observation) error, progress func(attempted, open int)) (model.Coverage, error) {
	plan := a.Plan
	cov := newCoverage(a)
	if err := e.g.Confirm(ctx, a); err != nil {
		cov.finish("not started: " + err.Error())
		return cov.Coverage, err
	}
	run := e.g.ForRun(plan.Budget)
	prober := protocol.New(run)

	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	limited, cancelLimit := context.WithTimeoutCause(ctx, plan.Budget.RunTimeout, errDeadline)
	defer cancelLimit()

	var mu sync.Mutex // guards cov and inFlight, and orders emit and progress
	inFlight := map[netip.AddrPort]bool{}
	var wg sync.WaitGroup
	work := make(chan attempt)
	for range min(plan.Budget.MaxConcurrent, cov.Planned) {
		wg.Go(func() {
			for w := range work {
				target := netip.AddrPortFrom(plan.Targets[w.target].Address, plan.Ports[w.port])
				mu.Lock()
				inFlight[target] = true
				mu.Unlock()
				c, err := run.Dial(limited, a, target)
				state := transport.Classify(err)
				if errors.Is(err, policy.ErrDenied) {
					stop(err)
				}
				var obs []model.Observation
				identified := true
				if err == nil {
					obs, err = prober.Inspect(limited, a, target, c)
					if errors.Is(err, policy.ErrDenied) {
						stop(err)
					}
					identified = err == nil
					if len(obs) == 0 { // stopped while identifying; the port did answer
						obs = []model.Observation{protocol.NewObservation(a, model.KindService, target.Addr(), target.Port(), model.MethodTCPConnect, model.ConfidenceObserved)}
						hint := protocol.InferFromPort(target.Port())
						obs[0].Service = &hint
					}
				}
				mu.Lock()
				delete(inFlight, target)
				cov.record(w, state, err, identified)
				for _, o := range obs {
					if err := emit(o); err != nil {
						stop(err)
						break
					}
				}
				if progress != nil {
					progress(cov.Attempted, cov.open)
				}
				mu.Unlock()
			}
		})
	}
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		t := time.NewTicker(watchInterval)
		defer t.Stop()
		for {
			select {
			case <-limited.Done():
				return
			case <-t.C:
				mu.Lock()
				open := slices.Collect(maps.Keys(inFlight))
				mu.Unlock()
				if err := e.g.Check(limited, a, open); err != nil && limited.Err() == nil {
					stop(err)
				}
			}
		}
	}()
	// Going through the addresses for each port, rather than the ports for
	// each address, spreads the load over the targets.
feed:
	for p := range plan.Ports {
		for t := range plan.Targets {
			select {
			case work <- attempt{t, p}:
			case <-limited.Done():
				break feed
			}
		}
	}
	close(work)
	wg.Wait()

	cause := context.Cause(limited) // nil if everything was attempted in time
	if cause == nil {
		// A change during the last attempts has nothing after it to notice.
		if err := e.g.Check(ctx, a, nil); err != nil {
			cause = err
		}
	}
	cancelLimit()
	<-watched
	cov.Connections = run.Connections()
	denied := errors.Is(cause, policy.ErrDenied)
	for _, o := range e.hosts(ctx, a, cov, denied) {
		if err := emit(o); err != nil {
			cause = err
			break
		}
	}
	switch {
	case cause == nil:
		cov.finish("")
		return cov.Coverage, nil
	case errors.Is(cause, errDeadline):
		cov.finish(errDeadline.Error())
		return cov.Coverage, nil
	case errors.Is(cause, context.Canceled):
		cov.finish("cancelled")
	default:
		cov.finish(cause.Error())
	}
	return cov.Coverage, cause
}

// hosts sets the state of each address and returns an observation for those
// there is evidence of. The neighbour table is read, never filled on purpose;
// after a denial it may describe another network and is left alone.
func (e *Engine) hosts(ctx context.Context, a model.Approval, cov *coverage, denied bool) []model.Observation {
	macs := map[netip.Addr]model.Neighbor{}
	if !denied {
		ns, err := e.net.Neighbors(context.WithoutCancel(ctx), a.Plan.Network.Interface)
		if err == nil {
			for _, n := range ns {
				macs[n.Address] = n
			}
		}
	}
	var out []model.Observation
	for i, t := range a.Plan.Targets {
		var n model.Neighbor
		if !t.Gateway.IsValid() {
			n = macs[t.Address]
		}
		mac := n.MAC
		// An entry someone configured says nothing about presence.
		state := cov.host(i, mac != "" && n.State != "permanent")
		if t.Local {
			mac = a.Plan.Network.InterfaceMAC // known without any neighbour entry
		}
		m := model.MethodTCPConnect
		switch state {
		case model.HostReachable:
		case model.HostPreviously:
			m = model.MethodNeighbor
		default:
			continue
		}
		o := protocol.NewObservation(a, model.KindHost, t.Address, 0, m, model.ConfidenceObserved)
		o.Host, o.MAC = state, mac
		if m == model.MethodNeighbor {
			o.Evidence.Note = "no answer to this scan; the operating system has a neighbour entry for the address"
		}
		out = append(out, o)
	}
	return out
}

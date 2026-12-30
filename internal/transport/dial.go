// Package transport is the only way Netra connects to a target. Every
// connection is checked against the approval, takes its place in the shared
// budget, is checked again, and is bound to the approved interface.
package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/n0bra1nce11/Netra/internal/budget"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
)

// Checker is the part of policy.Policy that transport needs.
type Checker interface {
	Check(ctx context.Context, a model.Approval, target netip.AddrPort) error
	CheckNetwork(ctx context.Context, a model.Approval) error
	Confirm(ctx context.Context, a model.Approval) error
}

// DialFunc opens one connection along a route.
type DialFunc func(ctx context.Context, r model.RouteContext, target netip.AddrPort) (net.Conn, error)

// Guarded opens connections inside an approval.
type Guarded struct {
	check  Checker
	limits []*budget.Limiter
	dial   DialFunc
	count  atomic.Int64
	parent *Guarded
}

// New returns a transport over the shared limiter. dial is SystemDial outside
// tests.
func New(c Checker, l *budget.Limiter, dial DialFunc) *Guarded {
	return &Guarded{check: c, limits: []*budget.Limiter{l}, dial: dial}
}

// ForRun returns a transport that also keeps to a run's own, lower limits.
func (g *Guarded) ForRun(b model.Budget) *Guarded {
	return &Guarded{check: g.check, limits: append([]*budget.Limiter{budget.New(b)}, g.limits...), dial: g.dial, parent: g}
}

// Connections returns how many connection attempts were made.
func (g *Guarded) Connections() int { return int(g.count.Load()) }

// Confirm reports whether a run may start under the approval.
func (g *Guarded) Confirm(ctx context.Context, a model.Approval) error {
	return g.check.Confirm(ctx, a)
}

// Check reports whether the approval still holds for the network and for the
// routes of the given targets.
func (g *Guarded) Check(ctx context.Context, a model.Approval, targets []netip.AddrPort) error {
	if err := g.check.CheckNetwork(ctx, a); err != nil {
		return err
	}
	for _, t := range targets {
		if err := g.check.Check(ctx, a, t); err != nil {
			return err
		}
	}
	return nil
}

// Dial opens one TCP connection to an approved target. There are no retries.
func (g *Guarded) Dial(ctx context.Context, a model.Approval, target netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := g.check.Check(ctx, a, target); err != nil {
		return nil, err
	}
	var releases []func()
	release := func() {
		for _, r := range releases {
			r()
		}
	}
	for _, l := range g.limits {
		r, err := l.Acquire(ctx, target.Addr().String())
		if err != nil {
			release()
			return nil, err
		}
		releases = append(releases, r)
	}
	// Waiting may have taken long enough for the network to change.
	if err := g.check.Check(ctx, a, target); err != nil {
		release()
		return nil, err
	}
	r := model.RouteContext{Target: target.Addr(), Interface: a.Plan.Network.Interface, Source: a.Plan.Source}
	for _, t := range a.Plan.Targets {
		if t.Address == target.Addr() {
			r.Gateway, r.Local = t.Gateway, t.Local
		}
	}
	if r.Local {
		r.Source = target.Addr()
	}
	for p := g; p != nil; p = p.parent {
		p.count.Add(1)
	}
	dctx, cancel := context.WithTimeout(ctx, a.Plan.Budget.ConnectTimeout)
	defer cancel()
	c, err := g.dial(dctx, r, target)
	if err != nil {
		release()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Silence means nothing if the network changed during the attempt.
		if err := g.check.Check(ctx, a, target); err != nil {
			return nil, err
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			// Only the connection's own time ran out. Package net's timeout
			// also matches context.DeadlineExceeded, which would read as "we
			// stopped" instead of "no answer".
			return nil, errNoAnswer
		}
		return nil, err
	}
	return &conn{Conn: c, release: release}, nil
}

var errNoAnswer = errors.New("no answer within the connect timeout")

type conn struct {
	net.Conn
	release func()
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// SystemDial connects from the approved address through the approved
// interface, or not at all.
func SystemDial(ctx context.Context, r model.RouteContext, target netip.AddrPort) (net.Conn, error) {
	if !target.Addr().Is4() || !r.Source.Is4() || r.Interface == "" {
		return nil, errors.New("connection without an approved IPv4 route")
	}
	d := net.Dialer{
		LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(r.Source, 0)),
		KeepAlive: -1,
	}
	if !r.Local { // the kernel carries traffic to its own addresses on loopback
		d.Control = func(_, _ string, raw syscall.RawConn) error {
			var serr error
			if err := raw.Control(func(fd uintptr) {
				serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, r.Interface)
			}); err != nil {
				return err
			}
			if serr != nil {
				return fmt.Errorf("cannot bind to interface %s: %w", r.Interface, serr)
			}
			return nil
		}
	}
	c, err := d.DialContext(ctx, "tcp4", target.String())
	if err != nil {
		return nil, err
	}
	local, ok1 := c.LocalAddr().(*net.TCPAddr)
	remote, ok2 := c.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || local.AddrPort().Addr().Unmap() != r.Source || remote.AddrPort().Addr().Unmap() != target.Addr() {
		c.Close()
		return nil, errors.New("the connection did not take the approved path")
	}
	return c, nil
}

// Classify says what a failed attempt shows about a port.
func Classify(err error) model.PortState {
	switch {
	case err == nil:
		return model.PortOpen
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, policy.ErrDenied):
		return model.PortUntested // this side stopped; the target was not heard
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return model.PortClosed
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.ETIMEDOUT), errors.Is(err, errNoAnswer):
		return model.PortNoResponse
	}
	return model.PortError
}

// ResolveApproved returns the addresses the user gave for a host name. Netra
// never asks a resolver, so an answer cannot lead outside the scope.
func (g *Guarded) ResolveApproved(ctx context.Context, a model.Approval, hostname string) ([]netip.Addr, error) {
	if err := g.check.CheckNetwork(ctx, a); err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, h := range a.Plan.Hostnames {
		if h.Name == strings.ToLower(hostname) {
			out = append(out, h.Address)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: host name is not in the plan", policy.ErrDenied)
	}
	return out, nil
}

// Package testnet is a network that exists only inside a test. It is not
// linked into the binary: the architecture test treats it as test code.
package testnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// Net is a fake provider and a fake dialer over the same address space.
type Net struct {
	mu       sync.Mutex
	Iface    model.Interface
	Gate     netip.Addr
	GateMAC  string
	Routes   map[netip.Addr]model.RouteContext
	Neigh    []model.Neighbor
	handlers map[netip.AddrPort]string
	silent   map[netip.AddrPort]bool
	down     map[netip.Addr]bool
	dials    []netip.AddrPort
	OnDial   func(netip.AddrPort)
}

// New returns a network 10.77.0.0/24 with this computer at .2 and a gateway
// at .1. Every other address refuses connections.
func New() *Net {
	return &Net{
		Iface: model.Interface{Name: "test0", Index: 7, Kind: model.KindEthernet, MAC: "02:00:00:00:00:02", Up: true, Scannable: true,
			Prefixes: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/24")}},
		Gate: netip.MustParseAddr("10.77.0.1"), GateMAC: "02:00:00:00:00:01",
		Routes: map[netip.Addr]model.RouteContext{}, handlers: map[netip.AddrPort]string{}, silent: map[netip.AddrPort]bool{}, down: map[netip.Addr]bool{},
	}
}

// Update changes the network under its lock.
func (n *Net) Update(f func(*Net)) { n.mu.Lock(); defer n.mu.Unlock(); f(n) }

// Serve makes target reach a real listener on loopback.
func (n *Net) Serve(target, listener string) {
	n.Update(func(n *Net) { n.handlers[netip.MustParseAddrPort(target)] = listener })
}

// Close makes target refuse connections again.
func (n *Net) Close(target string) {
	n.Update(func(n *Net) { delete(n.handlers, netip.MustParseAddrPort(target)) })
}

// Silence makes target swallow connection attempts.
func (n *Net) Silence(target string) {
	n.Update(func(n *Net) { n.silent[netip.MustParseAddrPort(target)] = true })
}

// Down makes an address answer nothing at all.
func (n *Net) Down(addr string) { n.Update(func(n *Net) { n.down[netip.MustParseAddr(addr)] = true }) }

// Dials returns every connection attempt so far.
func (n *Net) Dials() []netip.AddrPort {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]netip.AddrPort(nil), n.dials...)
}

// Interfaces implements platform.Provider.
func (n *Net) Interfaces(context.Context) ([]model.Interface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return []model.Interface{{Name: "lo", Index: 1, Kind: model.KindLoopback, Up: true, Reason: "loopback interface"}, n.Iface}, nil
}

// Gateway implements platform.Provider.
func (n *Net) Gateway(context.Context, string) (netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.Gate, nil
}

// Neighbors implements platform.Provider.
func (n *Net) Neighbors(context.Context, string) ([]model.Neighbor, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := append([]model.Neighbor(nil), n.Neigh...)
	if n.GateMAC != "" {
		out = append(out, model.Neighbor{Address: n.Gate, MAC: n.GateMAC, Interface: n.Iface.Name, State: "reachable"})
	}
	return out, nil
}

// Route implements platform.Provider.
func (n *Net) Route(_ context.Context, t netip.Addr) (model.RouteContext, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if r, ok := n.Routes[t]; ok {
		r.Target = t
		return r, nil
	}
	if len(n.Iface.Prefixes) == 0 {
		return model.RouteContext{}, errors.New("network is unreachable")
	}
	p := n.Iface.Prefixes[0]
	r := model.RouteContext{Target: t, Interface: n.Iface.Name, Source: p.Addr()}
	switch {
	case t == p.Addr():
		r.Local = true
	case !p.Contains(t):
		r.Gateway = n.Gate
	}
	return r, nil
}

type timeout struct{}

func (timeout) Error() string   { return "i/o timeout" }
func (timeout) Timeout() bool   { return true }
func (timeout) Temporary() bool { return true }

// Is matches what package net's own timeout does.
func (timeout) Is(err error) bool { return err == context.DeadlineExceeded }

// Dial stands in for the system dialer.
func (n *Net) Dial(ctx context.Context, _ model.RouteContext, t netip.AddrPort) (net.Conn, error) {
	n.mu.Lock()
	n.dials = append(n.dials, t)
	h, ok := n.handlers[t]
	quiet, hook := n.silent[t] || n.down[t.Addr()], n.OnDial
	n.mu.Unlock()
	if hook != nil {
		hook(t)
	}
	switch {
	case quiet:
		<-ctx.Done()
		if ctx.Err() == context.Canceled {
			return nil, ctx.Err()
		}
		return nil, &net.OpError{Op: "dial", Err: timeout{}}
	case ok:
		var d net.Dialer
		return d.DialContext(ctx, "tcp", h)
	}
	return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
}

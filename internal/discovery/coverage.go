package discovery

import (
	"slices"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/protocol"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
)

type coverage struct {
	model.Coverage
	tried []map[uint16]bool
	open  int
}

func newCoverage(a model.Approval) *coverage {
	p := a.Plan.Clone()
	c := &coverage{Coverage: model.Coverage{NetworkID: p.NetworkID, Interface: p.Network.Interface, Vantage: protocol.Vantage(a),
		ScopeDigest: p.Digest, Methods: p.Methods, Ports: p.Ports, Hostnames: p.Hostnames, Planned: len(p.Targets) * len(p.Ports)}}
	for _, t := range p.Targets {
		c.Targets = append(c.Targets, model.TargetCoverage{Address: t.Address.String(), Host: model.HostUntested})
		c.tried = append(c.tried, map[uint16]bool{})
	}
	return c
}

func (c *coverage) record(w attempt, s model.PortState, err error, identified bool) {
	t, port := &c.Targets[w.target], c.Ports[w.port]
	switch s {
	case model.PortOpen:
		t.Open = append(t.Open, port)
		c.open++
		if !identified {
			t.Unidentified = append(t.Unidentified, port)
			c.Unidentified++
		}
	case model.PortClosed:
		t.Closed = append(t.Closed, port)
	case model.PortNoResponse:
		t.NoResponse = append(t.NoResponse, port)
	case model.PortError:
		t.Errors = append(t.Errors, port)
		if c.Reason == "" {
			c.Reason, _ = sanitize.Text("some attempts failed on this computer: " + err.Error())
		}
	default:
		return // this side stopped before there was an answer
	}
	c.tried[w.target][port] = true
	c.Attempted++
}

func (c *coverage) host(i int, neighbor bool) model.HostState {
	t := &c.Targets[i]
	switch {
	case len(t.Open)+len(t.Closed) > 0:
		t.Host = model.HostReachable
	case len(t.NoResponse)+len(t.Errors) == 0:
		t.Host = model.HostUntested
	case neighbor:
		t.Host = model.HostPreviously
	case len(t.NoResponse) > 0:
		t.Host = model.HostUnresponsive
	case len(t.Errors) > 0:
		t.Host = model.HostUnknown
	}
	return t.Host
}

func (c *coverage) finish(reason string) {
	for i := range c.Targets {
		t := &c.Targets[i]
		for _, l := range [][]uint16{t.Open, t.Closed, t.NoResponse, t.Errors, t.Unidentified} {
			slices.Sort(l)
		}
		for _, p := range c.Ports {
			if !c.tried[i][p] {
				t.Untested = append(t.Untested, p)
			}
		}
	}
	failed := slices.ContainsFunc(c.Targets, func(t model.TargetCoverage) bool { return len(t.Errors) > 0 })
	c.Truncated = c.Attempted < c.Planned || c.Unidentified > 0 || failed
	if c.Unidentified > 0 && reason == "" && c.Reason == "" {
		reason = "some open ports could not be identified"
	}
	if reason != "" && (c.Truncated || c.Reason == "") {
		c.Reason, _ = sanitize.Text(reason)
	}
}

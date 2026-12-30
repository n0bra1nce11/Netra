package policy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
)

// Limits on the text of a scope.
const (
	maxEntries   = 256
	maxPorts     = 1024
	maxHostnames = 64
)

// ErrUnidentified means that this network cannot be told from another one with
// the same addresses, so results and approvals could end up mixed.
var ErrUnidentified = errors.New("the hardware address of the network's gateway is not known at the moment, so this network cannot be told from another with the same addresses; use the network briefly, for example open a web page, and try again")

// ProbesPerOpenPort is the most follow-up connections one open port causes
// for one name: one with TLS and one without.
const ProbesPerOpenPort = 2

// Preview normalises a scope and computes its workload. It asks the kernel
// about routes and sends nothing.
func (p *Policy) Preview(ctx context.Context, s model.Scope, pr model.Profile) (model.Plan, error) {
	fail := func(err error) (model.Plan, error) { return model.Plan{}, err }
	id, sources, err := p.identity(ctx, s.Interface)
	if err != nil {
		return fail(err)
	}
	if id.Gateway != "" && id.GatewayMAC == "" {
		return fail(ErrUnidentified)
	}
	budget, err := p.budget(pr.Budget)
	if err != nil {
		return fail(err)
	}
	ports, methods, err := normaliseProfile(pr)
	if err != nil {
		return fail(err)
	}
	if len(s.Name) > 100 || len(pr.Name) > 100 {
		return fail(errors.New("the name is longer than 100 bytes"))
	}
	plan := model.Plan{SchemaVersion: model.SchemaVersion, Name: s.Name, Network: id, NetworkID: networkID(id),
		Profile: pr.Name, Ports: ports, Methods: methods, Budget: budget}

	addrs, excluded, err := expand(s, budget.MaxAddresses)
	if err != nil {
		return fail(err)
	}
	plan.Excluded = excluded
	connected := func(a netip.Addr) (string, bool) {
		for _, x := range strings.Fields(id.Prefix) {
			n := netip.MustParsePrefix(x)
			if n.Bits() > 30 || !n.Contains(a) {
				continue
			}
			if a == n.Addr() {
				return "network address of the connected subnet", true
			}
			if a == lastAddr(n) {
				return "broadcast address of the connected subnet", true
			}
		}
		return "", false
	}
	for _, a := range addrs {
		if why, ok := connected(a); ok {
			plan.Excluded = append(plan.Excluded, model.Excluded{Address: a.String(), Reason: why})
			continue
		}
		r, err := p.net.Route(ctx, a)
		if err != nil {
			return fail(fmt.Errorf("no route to %s: %w", a, err))
		}
		if r.Interface != s.Interface {
			return fail(fmt.Errorf("%s would leave through interface %s, not %s", a, r.Interface, s.Interface))
		}
		t := model.PlannedTarget{Address: a, Gateway: r.Gateway, Local: r.Local}
		if !r.Local {
			if !slices.Contains(sources, r.Source) || (plan.Source.IsValid() && plan.Source != r.Source) {
				return fail(fmt.Errorf("%s would be reached from the unexpected address %s", a, r.Source))
			}
			plan.Source = r.Source
		}
		if !r.Direct() {
			if !s.AllowRouted {
				return fail(fmt.Errorf("%s is a routed target behind %s; routed targets need explicit permission in the scope", a, r.Gateway))
			}
			if !privateIPv4(r.Gateway) {
				return fail(fmt.Errorf("the gateway to %s is not a private address", a))
			}
			plan.Routed = true
		}
		plan.Targets = append(plan.Targets, t)
	}
	if len(plan.Targets) == 0 {
		return fail(errors.New("the scope has no targets left after exclusions"))
	}
	if !plan.Source.IsValid() {
		plan.Source = plan.Targets[0].Address
	}
	if plan.Hostnames, err = hostnames(s.Hostnames, plan.Targets); err != nil {
		return fail(err)
	}
	estimate(&plan)
	plan.Digest = planDigest(plan)
	return plan, nil
}

func (p *Policy) budget(b model.Budget) (model.Budget, error) {
	g := p.cfg.Budget
	b.MaxAddresses = cmpOr(b.MaxAddresses, g.MaxAddresses)
	b.MaxConcurrent = cmpOr(b.MaxConcurrent, g.MaxConcurrent)
	b.AttemptsPerSecond = cmpOr(b.AttemptsPerSecond, g.AttemptsPerSecond)
	b.ConnectTimeout = cmpOr(b.ConnectTimeout, g.ConnectTimeout)
	b.ProbeTimeout = cmpOr(b.ProbeTimeout, g.ProbeTimeout)
	b.RunTimeout = cmpOr(b.RunTimeout, g.RunTimeout)
	if err := config.ValidateBudget(b); err != nil {
		return b, err
	}
	if b.MaxAddresses > g.MaxAddresses || b.MaxConcurrent > g.MaxConcurrent || b.AttemptsPerSecond > g.AttemptsPerSecond ||
		b.ConnectTimeout > g.ConnectTimeout || b.ProbeTimeout > g.ProbeTimeout || b.RunTimeout > g.RunTimeout {
		return b, errors.New("a profile cannot go beyond the configured limits")
	}
	return b, nil
}

func cmpOr[T comparable](v, d T) T {
	var zero T
	if v == zero {
		return d
	}
	return v
}

func normaliseProfile(pr model.Profile) ([]uint16, []model.Method, error) {
	ports := slices.Clone(pr.Ports)
	slices.Sort(ports)
	ports = slices.Compact(ports)
	switch {
	case len(ports) == 0:
		return nil, nil, errors.New("the profile has no ports")
	case len(ports) > maxPorts:
		return nil, nil, fmt.Errorf("a profile can have at most %d ports; choose a smaller set", maxPorts)
	case ports[0] == 0:
		return nil, nil, errors.New("port 0 cannot be scanned")
	}
	var methods []model.Method
	for _, m := range model.ActiveMethods { // canonical order
		if slices.Contains(pr.Methods, m) {
			methods = append(methods, m)
		}
	}
	for _, m := range pr.Methods {
		if !slices.Contains(model.ActiveMethods, m) {
			return nil, nil, fmt.Errorf("%q is not a scan method", m)
		}
	}
	if !slices.Contains(methods, model.MethodTCPConnect) {
		return nil, nil, errors.New("a scan needs the tcp-connect method")
	}
	return ports, methods, nil
}

func parseTarget(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, fmt.Errorf("%q is not an IPv4 address or CIDR block", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	if !p.Addr().Is4() {
		return p, fmt.Errorf("%s: only IPv4 is supported", s)
	}
	if !slices.ContainsFunc(private, func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) }) {
		return p, fmt.Errorf("%s is not inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16", s)
	}
	return p, nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= uint32(uint64(1)<<(32-p.Bits()) - 1)
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// expand lists the addresses of a scope once each, in order.
func expand(s model.Scope, limit int) ([]netip.Addr, []model.Excluded, error) {
	if len(s.Targets) == 0 {
		return nil, nil, errors.New("the scope has no targets")
	}
	if len(s.Targets) > maxEntries*4 || len(s.Exclusions) > maxEntries*4 {
		return nil, nil, errors.New("the scope has too many entries")
	}
	var skip []netip.Prefix
	for _, x := range s.Exclusions {
		p, err := parseTarget(x)
		if err != nil {
			return nil, nil, fmt.Errorf("exclusion: %w", err)
		}
		skip = append(skip, p)
	}
	tooBig := func(what string) error {
		return fmt.Errorf("%s has more than %d addresses; choose a smaller scope, such as single /%d blocks scanned one after another", what, limit, prefixFor(limit))
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	var excluded []model.Excluded
	for _, x := range s.Targets {
		p, err := parseTarget(x)
		if err != nil {
			return nil, nil, fmt.Errorf("target: %w", err)
		}
		// Refuse by arithmetic, before anything is expanded.
		if 32-p.Bits() > 16 || 1<<(32-p.Bits()) > limit*2 {
			return nil, nil, tooBig(p.String())
		}
		for a := p.Addr(); p.Contains(a); a = a.Next() {
			if seen[a] {
				continue
			}
			seen[a] = true
			if slices.ContainsFunc(skip, func(e netip.Prefix) bool { return e.Contains(a) }) {
				excluded = append(excluded, model.Excluded{Address: a.String(), Reason: "excluded by you"})
				continue
			}
			if out = append(out, a); len(out) > limit {
				return nil, nil, tooBig("the scope")
			}
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out, excluded, nil
}

func prefixFor(n int) int {
	bits := 32
	for size := 1; size*2 <= n; size *= 2 {
		bits--
	}
	return bits
}

var hostRE = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

func hostnames(in []model.HostMapping, targets []model.PlannedTarget) ([]model.HostMapping, error) {
	if len(in) > maxHostnames {
		return nil, fmt.Errorf("a scope can have at most %d host names", maxHostnames)
	}
	var out []model.HostMapping
	for _, h := range in {
		h.Name = strings.TrimSuffix(strings.ToLower(h.Name), ".")
		if _, err := netip.ParseAddr(h.Name); err == nil || len(h.Name) > 253 || !hostRE.MatchString(h.Name) {
			return nil, fmt.Errorf("%q is not a host name", h.Name)
		}
		if !slices.ContainsFunc(targets, func(t model.PlannedTarget) bool { return t.Address == h.Address }) {
			return nil, fmt.Errorf("host name %s must be given an address that is in the scope", h.Name)
		}
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out, nil
}

func estimate(p *model.Plan) {
	e := &p.Estimate
	e.ConnectAttempts = len(p.Targets) * len(p.Ports)
	perName := 0
	if p.Allows(model.MethodHTTP) {
		perName++
	}
	if p.Allows(model.MethodTLS) {
		perName++
	}
	e.MaxProbeAttempts = (len(p.Targets) + len(p.Hostnames)) * len(p.Ports) * perName
	rate := time.Duration(p.Budget.AttemptsPerSecond)
	e.MinimumDuration = time.Duration(e.ConnectAttempts) * time.Second / rate
	silent := time.Duration(e.ConnectAttempts) * p.Budget.ConnectTimeout / time.Duration(p.Budget.MaxConcurrent)
	most := time.Duration(e.ConnectAttempts+e.MaxProbeAttempts) * time.Second / rate
	switch {
	case e.MinimumDuration > p.Budget.RunTimeout:
		e.LikelyTruncated = true
		p.Warnings = append(p.Warnings, fmt.Sprintf("At %d attempts per second the plan needs at least %s, but a run ends after %s. Part of it would stay untested; choose a smaller scope or fewer ports.",
			p.Budget.AttemptsPerSecond, e.MinimumDuration.Round(time.Second), p.Budget.RunTimeout))
	case silent > p.Budget.RunTimeout || most > p.Budget.RunTimeout:
		p.Warnings = append(p.Warnings, "Many silent addresses or open ports could use up the run's time limit; what is left would be reported as untested.")
	}
}

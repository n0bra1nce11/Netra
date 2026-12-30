package policy_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/testnet"
)

var ctx = context.Background()

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func setup() (*testnet.Net, *policy.Policy, *clock) {
	n, c := testnet.New(), &clock{time.Unix(1800000000, 0)}
	return n, policy.New(n, config.Default(), c.now), c
}

func scope(targets ...string) model.Scope { return model.Scope{Interface: "test0", Targets: targets} }

func profile(ports ...uint16) model.Profile {
	return model.Profile{Name: "t", Ports: ports, Methods: []model.Method{model.MethodTCPConnect}}
}

func ports(n int) (p []uint16) {
	for i := range n {
		p = append(p, uint16(8000+i))
	}
	return p
}

func approve(t *testing.T, p *policy.Policy, s model.Scope, pr model.Profile) model.Approval {
	t.Helper()
	plan, err := p.Preview(ctx, s, pr)
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Authorize(plan, model.Acknowledgement{Authorized: true, ValidFor: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func at(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestRFC1918Only(t *testing.T) {
	_, p, _ := setup()
	for _, bad := range []string{"8.8.8.8", "8.8.8.0/24", "100.64.0.1", "169.254.1.1", "127.0.0.1", "127.0.0.0/24", "0.0.0.0/0", "10.0.0.0/7",
		"172.15.0.1", "172.32.0.1", "172.16.0.0/11", "192.169.0.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "", "host.test", "10.0.0.1-5", "10.77.0.0/33", "010.77.0.5"} {
		s := scope(bad)
		s.AllowRouted = true
		if _, err := p.Preview(ctx, s, profile(80)); err == nil {
			t.Errorf("accepted target %q", bad)
		}
	}
}

func TestRejectPublicIPv6VPN(t *testing.T) {
	n, p, _ := setup()
	for _, bad := range []string{"::1", "fe80::1", "fd00::/120", "::ffff:10.77.0.5", "2001:db8::1"} {
		if _, err := p.Preview(ctx, scope(bad), profile(80)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	n.Update(func(n *testnet.Net) {
		n.Iface.Kind, n.Iface.Scannable, n.Iface.Reason = model.KindTunnel, false, "tunnel"
	})
	if _, err := p.Preview(ctx, scope("10.77.0.5"), profile(80)); err == nil {
		t.Error("accepted a tunnel interface")
	}
	for _, name := range []string{"lo", "absent", ""} {
		s := scope("10.77.0.5")
		s.Interface = name
		if _, err := p.Preview(ctx, s, profile(80)); err == nil {
			t.Errorf("accepted interface %q", name)
		}
	}
}

func TestRoutedExplicitOnly(t *testing.T) {
	n, p, _ := setup()
	s := scope("10.88.0.5")
	if _, err := p.Preview(ctx, s, profile(80)); err == nil || !strings.Contains(err.Error(), "routed") {
		t.Errorf("routed target without permission: %v", err)
	}
	s.AllowRouted = true
	plan, err := p.Preview(ctx, s, profile(80))
	if err != nil || !plan.Routed || plan.Targets[0].Gateway.String() != "10.77.0.1" {
		t.Errorf("%+v %v", plan, err)
	}
	// A route that leaves by another interface is never accepted.
	n.Update(func(n *testnet.Net) {
		n.Routes[netip.MustParseAddr("10.88.0.5")] = model.RouteContext{Interface: "tun0", Source: netip.MustParseAddr("10.9.0.2")}
	})
	if _, err := p.Preview(ctx, s, profile(80)); err == nil {
		t.Error("accepted a target that is routed through another interface")
	}
}

func TestExactDedupExclusions(t *testing.T) {
	_, p, _ := setup()
	s := scope("10.77.0.0/29", "10.77.0.5", "10.77.0.4/30", "10.77.0.0/29")
	s.Exclusions = []string{"10.77.0.6", "10.77.0.2/31"}
	pr := profile(443, 80, 443)
	plan, err := p.Preview(ctx, s, pr)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range plan.Targets {
		got = append(got, x.Address.String())
	}
	// .0 is the network address of the connected subnet.
	if want := "10.77.0.1 10.77.0.4 10.77.0.5 10.77.0.7"; strings.Join(got, " ") != want {
		t.Errorf("targets %v, want %s", got, want)
	}
	if fmt.Sprint(plan.Ports) != "[80 443]" || plan.Estimate.ConnectAttempts != 8 {
		t.Errorf("ports %v, attempts %d", plan.Ports, plan.Estimate.ConnectAttempts)
	}
	if len(plan.Excluded) != 4 {
		t.Errorf("excluded %+v", plan.Excluded)
	}
	s.Exclusions = []string{"10.77.0.0/24"}
	if _, err := p.Preview(ctx, s, pr); err == nil {
		t.Error("accepted a plan without targets")
	}
}

func TestPreviewZeroConnections(t *testing.T) {
	n, p, _ := setup()
	a := approve(t, p, scope("10.77.0.0/24"), profile(ports(30)...))
	_ = a
	if d := n.Dials(); len(d) != 0 {
		t.Errorf("preview and approval made %d connections", len(d))
	}
}

func TestPlanLowerBound(t *testing.T) {
	_, p, _ := setup()
	s := scope("10.88.0.0/24")
	s.AllowRouted = true
	plan, err := p.Preview(ctx, s, profile(ports(30)...))
	if err != nil {
		t.Fatal(err)
	}
	e := plan.Estimate
	if e.ConnectAttempts != 7680 || e.MinimumDuration != 384*time.Second || e.LikelyTruncated || e.MaxProbeAttempts != 0 || e.Retries != 0 {
		t.Errorf("%+v", e)
	}
	pr := profile(ports(30)...)
	pr.Methods = append(pr.Methods, model.MethodHTTP, model.MethodTLS, model.MethodGreeting)
	if plan, _ = p.Preview(ctx, s, pr); plan.Estimate.MaxProbeAttempts != 2*7680 {
		t.Errorf("probe estimate %d", plan.Estimate.MaxProbeAttempts)
	}
}

func TestBudgetPreviewWarns(t *testing.T) {
	_, p, _ := setup()
	s := scope("10.88.0.0/24")
	s.AllowRouted = true
	plan, err := p.Preview(ctx, s, profile(ports(100)...))
	if err != nil || !plan.Estimate.LikelyTruncated || len(plan.Warnings) == 0 || !strings.Contains(strings.Join(plan.Warnings, " "), "smaller") {
		t.Errorf("%+v %v %v", plan.Estimate, plan.Warnings, err)
	}
	for _, big := range []string{"10.88.0.0/16", "10.88.0.0/23", "10.0.0.0/8"} {
		s.Targets = []string{big}
		if _, err := p.Preview(ctx, s, profile(80)); err == nil || !strings.Contains(err.Error(), "smaller") {
			t.Errorf("%s: %v", big, err)
		}
	}
	pr := profile(80)
	pr.Budget.AttemptsPerSecond = 21
	if _, err := p.Preview(ctx, scope("10.77.0.5"), pr); err == nil {
		t.Error("a profile raised the global rate")
	}
	for name, spoil := range map[string]func(*model.Profile){
		"no ports":   func(p *model.Profile) { p.Ports = nil },
		"port 0":     func(p *model.Profile) { p.Ports = []uint16{0} },
		"all ports":  func(p *model.Profile) { p.Ports = ports(2000) },
		"no connect": func(p *model.Profile) { p.Methods = []model.Method{model.MethodHTTP} },
		"import":     func(p *model.Profile) { p.Methods = append(p.Methods, model.MethodImport) },
	} {
		pr := profile(80)
		spoil(&pr)
		if _, err := p.Preview(ctx, scope("10.77.0.5"), pr); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHostnamesAreMappedAndBounded(t *testing.T) {
	_, p, _ := setup()
	s := scope("10.77.0.5")
	s.Hostnames = []model.HostMapping{{Name: "App.Example.TEST.", Address: netip.MustParseAddr("10.77.0.5")}}
	plan, err := p.Preview(ctx, s, profile(80))
	if err != nil || plan.Hostnames[0].Name != "app.example.test" {
		t.Errorf("%+v %v", plan.Hostnames, err)
	}
	for _, h := range []model.HostMapping{
		{Name: "app.test", Address: netip.MustParseAddr("10.77.0.6")}, {Name: "app.test", Address: netip.MustParseAddr("8.8.8.8")}, {Name: "app.test"},
		{Name: "a b", Address: netip.MustParseAddr("10.77.0.5")}, {Name: "a\r\nX: y", Address: netip.MustParseAddr("10.77.0.5")},
		{Name: "", Address: netip.MustParseAddr("10.77.0.5")}, {Name: "10.77.0.9", Address: netip.MustParseAddr("10.77.0.5")},
	} {
		s.Hostnames = []model.HostMapping{h}
		if _, err := p.Preview(ctx, s, profile(80)); err == nil {
			t.Errorf("accepted %+v", h)
		}
	}
}

func TestAuthorizeNeedsAcknowledgement(t *testing.T) {
	_, p, _ := setup()
	plan, _ := p.Preview(ctx, scope("10.77.0.5"), profile(80))
	if _, err := p.Authorize(plan, model.Acknowledgement{}); err == nil {
		t.Error("approved without acknowledgement")
	}
	if _, err := p.Authorize(plan, model.Acknowledgement{Authorized: true, ValidFor: 365 * 24 * time.Hour}); err == nil {
		t.Error("approved for a year")
	}
	plan.Ports = append(plan.Ports, 81)
	if _, err := p.Authorize(plan, model.Acknowledgement{Authorized: true}); err == nil {
		t.Error("approved a plan that was changed after its preview")
	}
}

func TestApprovalBindsAllFields(t *testing.T) {
	_, p, _ := setup()
	good := approve(t, p, scope("10.77.0.5", "10.77.0.6"), profile(80, 81))
	if err := p.Check(ctx, good, at("10.77.0.5:80")); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*model.Approval){
		"targets":   func(a *model.Approval) { a.Plan.Targets[0].Address = netip.MustParseAddr("10.77.0.9") },
		"ports":     func(a *model.Approval) { a.Plan.Ports[1] = 82 },
		"methods":   func(a *model.Approval) { a.Plan.Methods = append(a.Plan.Methods, model.MethodHTTP) },
		"budget":    func(a *model.Approval) { a.Plan.Budget.AttemptsPerSecond++ },
		"source":    func(a *model.Approval) { a.Plan.Source = netip.MustParseAddr("10.77.0.3") },
		"network":   func(a *model.Approval) { a.Plan.Network.GatewayMAC = "02:00:00:00:00:99" },
		"expiry":    func(a *model.Approval) { a.ExpiresAt = a.ExpiresAt.Add(time.Hour) },
		"profile":   func(a *model.Approval) { a.Plan.Profile = "other" },
		"hostnames": func(a *model.Approval) { a.Plan.Hostnames = []model.HostMapping{{Name: "x"}} },
		"ack":       func(a *model.Approval) { a.Ack.By = "someone else" },
		"revoked":   func(a *model.Approval) { a.Revoked = true },
		"empty":     func(a *model.Approval) { *a = model.Approval{} },
	} {
		a := good
		a.Plan = good.Plan.Clone()
		spoil(&a)
		if err := p.Check(ctx, a, at("10.77.0.5:80")); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, out := range []string{"10.77.0.7:80", "10.77.0.5:82", "8.8.8.8:80", "[::ffff:10.77.0.5]:80", "127.0.0.1:80"} {
		if err := p.Check(ctx, good, at(out)); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("%s: %v", out, err)
		}
	}
}

func TestExpiredApproval(t *testing.T) {
	_, p, c := setup()
	a := approve(t, p, scope("10.77.0.5"), profile(80))
	c.t = c.t.Add(time.Hour)
	if err := p.Check(ctx, a, at("10.77.0.5:80")); !errors.Is(err, policy.ErrDenied) {
		t.Errorf("at expiry: %v", err)
	}
	c.t = c.t.Add(-2 * time.Hour)
	if err := p.Check(ctx, a, at("10.77.0.5:80")); !errors.Is(err, policy.ErrDenied) {
		t.Errorf("before approval: %v", err)
	}
}

// The same prefix and even the same gateway address on another network.
func TestNetworkIdentityChanged(t *testing.T) {
	for name, change := range map[string]func(*testnet.Net){
		"gateway mac":     func(n *testnet.Net) { n.GateMAC = "02:00:00:00:00:aa" },
		"gateway":         func(n *testnet.Net) { n.Gate = netip.MustParseAddr("10.77.0.254") },
		"no gateway":      func(n *testnet.Net) { n.Gate = netip.Addr{} },
		"interface mac":   func(n *testnet.Net) { n.Iface.MAC = "02:00:00:00:00:bb" },
		"interface index": func(n *testnet.Net) { n.Iface.Index++ },
		"prefix":          func(n *testnet.Net) { n.Iface.Prefixes = []netip.Prefix{netip.MustParsePrefix("10.77.0.2/16")} },
		"address":         func(n *testnet.Net) { n.Iface.Prefixes = []netip.Prefix{netip.MustParsePrefix("10.77.0.3/24")} },
		"down":            func(n *testnet.Net) { n.Iface.Up, n.Iface.Scannable, n.Iface.Reason = false, false, "down" },
		"gone":            func(n *testnet.Net) { n.Iface.Name = "test1" },
	} {
		n, p, _ := setup()
		a := approve(t, p, scope("10.77.0.5"), profile(80))
		n.Update(change)
		if err := p.Check(ctx, a, at("10.77.0.5:80")); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
		if err := p.CheckNetwork(ctx, a); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("%s: CheckNetwork: %v", name, err)
		}
	}
	// A neighbour entry that aged out is not a change of network.
	n, p, _ := setup()
	a := approve(t, p, scope("10.77.0.5"), profile(80))
	n.Update(func(n *testnet.Net) { n.GateMAC = "" })
	if err := p.Check(ctx, a, at("10.77.0.5:80")); err != nil {
		t.Errorf("aged gateway entry: %v", err)
	}
	// It is not a confirmation either, so no run may start on it.
	if err := p.Confirm(ctx, a); !errors.Is(err, policy.ErrUnconfirmed) || !errors.Is(err, policy.ErrDenied) {
		t.Errorf("unconfirmed network: %v", err)
	}
	n.Update(func(n *testnet.Net) { n.GateMAC = "02:00:00:00:00:01" })
	if err := p.Confirm(ctx, a); err != nil {
		t.Errorf("confirmed network: %v", err)
	}
}

func TestRouteChangedBeforeDial(t *testing.T) {
	target := netip.MustParseAddr("10.77.0.5")
	for name, r := range map[string]model.RouteContext{
		"interface": {Interface: "tun0", Source: netip.MustParseAddr("10.77.0.2")},
		"source":    {Interface: "test0", Source: netip.MustParseAddr("10.77.0.99")},
		"gateway":   {Interface: "test0", Source: netip.MustParseAddr("10.77.0.2"), Gateway: netip.MustParseAddr("10.77.0.1")},
		"local":     {Interface: "test0", Source: netip.MustParseAddr("10.77.0.2"), Local: true},
	} {
		n, p, _ := setup()
		a := approve(t, p, scope("10.77.0.5"), profile(80))
		n.Update(func(n *testnet.Net) { n.Routes[target] = r })
		if err := p.Check(ctx, a, at("10.77.0.5:80")); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPublicGatewayRefused(t *testing.T) {
	n, p, _ := setup()
	n.Update(func(n *testnet.Net) {
		n.Routes[netip.MustParseAddr("10.88.0.5")] = model.RouteContext{Interface: "test0", Source: netip.MustParseAddr("10.77.0.2"), Gateway: netip.MustParseAddr("203.0.113.1")}
	})
	s := scope("10.88.0.5")
	s.AllowRouted = true
	if _, err := p.Preview(t.Context(), s, profile(80)); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Errorf("a private address behind a public gateway: %v", err)
	}
}

// Whatever is typed as a target, a plan holds private addresses only, each
// once, and no more than the limit.
func FuzzTargets(f *testing.F) {
	for _, s := range []string{"10.77.0.5", "10.77.0.0/28", "10.77.0.1-10.77.0.9", "10.77.0.1-9", "0.0.0.0/0", "::ffff:10.0.0.1", "010.0.0.1", "10.0.0.1%eth0", "192.168.0.0/15", "-", "/"} {
		f.Add(s, "10.77.0.3")
	}
	f.Fuzz(func(t *testing.T, target, exclude string) {
		_, p, _ := setup()
		s := scope(target)
		s.Exclusions, s.AllowRouted = []string{exclude}, true
		plan, err := p.Preview(t.Context(), s, profile(80))
		if err != nil {
			return
		}
		if len(plan.Targets) == 0 || len(plan.Targets) > plan.Budget.MaxAddresses {
			t.Fatalf("%d targets", len(plan.Targets))
		}
		for i, x := range plan.Targets {
			if a := x.Address; !a.Is4() || !a.IsPrivate() || i > 0 && !plan.Targets[i-1].Address.Less(a) {
				t.Fatalf("%q gives %v", target, plan.Targets)
			}
			if x.Address.String() == exclude {
				t.Fatalf("%q was excluded", exclude)
			}
		}
	})
}

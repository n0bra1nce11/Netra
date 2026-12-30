package discovery_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/budget"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/discovery"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/testnet"
	"github.com/n0bra1nce11/Netra/internal/transport"
)

type lab struct {
	net    *testnet.Net
	policy *policy.Policy
	engine *discovery.Engine
}

func newLab(c config.Config) lab {
	n := testnet.New()
	p := policy.New(n, c, time.Now)
	return lab{n, p, discovery.New(transport.New(p, budget.New(c.Budget), n.Dial), n)}
}

func (l lab) approve(t *testing.T, targets []string, ports ...uint16) model.Approval {
	t.Helper()
	plan, err := l.policy.Preview(t.Context(), model.Scope{Interface: "test0", Targets: targets}, model.Profile{Name: "t", Ports: ports, Methods: model.ActiveMethods})
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.policy.Authorize(plan, model.Acknowledgement{Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func ssh(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "SSH-2.0-OpenSSH_9.6\r\n")
			c.Close()
		}
	}()
	return l.Addr().String()
}

func scan(ctx context.Context, l lab, a model.Approval) ([]model.Observation, model.Coverage, error) {
	var obs []model.Observation
	c, err := l.engine.Scan(ctx, a, func(o model.Observation) error { obs = append(obs, o); return nil }, nil)
	return obs, c, err
}

func fast() config.Config {
	c := config.Default()
	c.Budget.AttemptsPerSecond = 50
	c.Budget.ConnectTimeout = 200 * time.Millisecond
	return c
}

func TestOpenRefusedAndTimeout(t *testing.T) {
	l := newLab(fast())
	l.net.Serve("10.77.0.5:22", ssh(t))
	l.net.Silence("10.77.0.5:81")
	a := l.approve(t, []string{"10.77.0.5"}, 22, 80, 81)
	obs, c, err := scan(t.Context(), l, a)
	if err != nil {
		t.Fatal(err)
	}
	for port, want := range map[uint16]model.PortState{22: model.PortOpen, 80: model.PortClosed, 81: model.PortNoResponse, 9: model.PortUntested} {
		if got := c.State("10.77.0.5", port); got != want {
			t.Errorf("port %d: %s, want %s", port, got, want)
		}
	}
	if !c.Complete() || c.Planned != 3 || c.Attempted != 3 || c.Connections < 3 || c.NetworkID != a.Plan.NetworkID || c.Vantage == "" {
		t.Errorf("%+v", c)
	}
	var kinds []string
	for _, o := range obs {
		if err := model.ValidateObservation(o); err != nil {
			t.Error(err)
		}
		kinds = append(kinds, string(o.Kind))
	}
	slices.Sort(kinds)
	if fmt.Sprint(kinds) != "[host service]" {
		t.Errorf("observations %v: closed and silent ports belong in the coverage only", kinds)
	}
}

func TestReachableVsUntested(t *testing.T) {
	l := newLab(fast())
	l.net.Down("10.77.0.6")
	a := l.approve(t, []string{"10.77.0.5", "10.77.0.6"}, 80)
	obs, c, err := scan(t.Context(), l, a)
	if err != nil {
		t.Fatal(err)
	}
	five, _ := c.Target("10.77.0.5")
	six, _ := c.Target("10.77.0.6")
	if five.Host != model.HostReachable { // a refusal is an answer
		t.Errorf("10.77.0.5: %s", five.Host)
	}
	if six.Host != model.HostUnresponsive {
		t.Errorf("10.77.0.6: %s", six.Host)
	}
	if _, ok := c.Target("10.77.0.7"); ok {
		t.Error("an address outside the plan has coverage")
	}
	if len(obs) != 1 || obs[0].Address != "10.77.0.5" || obs[0].Host != model.HostReachable {
		t.Errorf("%+v", obs)
	}
}

func TestNeighborOnlyNotConfirmed(t *testing.T) {
	l := newLab(fast())
	l.net.Down("10.77.0.6")
	l.net.Update(func(n *testnet.Net) {
		n.Neigh = []model.Neighbor{{Address: netip.MustParseAddr("10.77.0.6"), MAC: "02:00:00:00:00:06", Interface: "test0", State: "stale", Stale: true},
			{Address: netip.MustParseAddr("10.77.0.200"), MAC: "02:00:00:00:00:c8", Interface: "test0", State: "reachable"}}
	})
	a := l.approve(t, []string{"10.77.0.6"}, 80)
	obs, c, err := scan(t.Context(), l, a)
	if err != nil {
		t.Fatal(err)
	}
	if six, _ := c.Target("10.77.0.6"); six.Host != model.HostPreviously || six.Host.Known() {
		t.Errorf("%+v", six)
	}
	if len(obs) != 1 || obs[0].Host != model.HostPreviously || obs[0].Evidence.Method != model.MethodNeighbor || obs[0].MAC != "02:00:00:00:00:06" {
		t.Errorf("%+v", obs)
	}
}

func TestCoverageOnCancel(t *testing.T) {
	c := fast()
	c.Budget.AttemptsPerSecond = 20
	l := newLab(c)
	a := l.approve(t, []string{"10.77.0.0/26"}, 80, 81)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(500*time.Millisecond, cancel)
	start := time.Now()
	obs, cov, err := scan(ctx, l, a)
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("cancelling took %s", d-500*time.Millisecond)
	}
	if !errors.Is(err, context.Canceled) || !cov.Truncated || cov.Attempted == 0 || cov.Attempted >= cov.Planned || cov.Complete() || len(obs) == 0 {
		t.Errorf("%v attempted %d of %d, %d observations", err, cov.Attempted, cov.Planned, len(obs))
	}
	tested, untested := 0, 0
	for _, x := range cov.Targets {
		tested += len(x.Open) + len(x.Closed) + len(x.NoResponse) + len(x.Errors)
		untested += len(x.Untested)
		if len(x.Untested) == 2 && x.Host != model.HostUntested {
			t.Errorf("%s was never tried but is %s", x.Address, x.Host)
		}
	}
	if tested != cov.Attempted || tested+untested != cov.Planned {
		t.Errorf("tested %d, untested %d, planned %d", tested, untested, cov.Planned)
	}
}

func TestRunDeadline(t *testing.T) {
	c := fast()
	c.Budget.RunTimeout, c.Budget.AttemptsPerSecond = time.Second, 10
	l := newLab(c)
	a := l.approve(t, []string{"10.77.0.0/26"}, 80)
	if !a.Plan.Estimate.LikelyTruncated {
		t.Error("the preview did not say that the plan does not fit")
	}
	start := time.Now()
	_, cov, err := scan(t.Context(), l, a)
	if d := time.Since(start); d < 900*time.Millisecond || d > 2*time.Second {
		t.Errorf("ran for %s with a limit of 1s", d)
	}
	if err != nil || !cov.Truncated || cov.Reason == "" || cov.Attempted > 12 {
		t.Errorf("%v %+v", err, cov)
	}
}

func TestBoundedTargets(t *testing.T) {
	l := newLab(fast())
	a := l.approve(t, []string{"10.77.0.4/30"}, 80, 443)
	if _, _, err := scan(t.Context(), l, a); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, x := range []string{"4", "5", "6", "7"} {
		want["10.77.0."+x+":80"], want["10.77.0."+x+":443"] = true, true
	}
	d := n(l)
	if len(d) != 8 {
		t.Errorf("%d attempts, want 8", len(d))
	}
	for _, x := range d {
		if !want[x.String()] {
			t.Errorf("unexpected attempt at %s", x)
		}
	}
}

func n(l lab) []netip.AddrPort { return l.net.Dials() }

func TestNoWorkBeforeApproval(t *testing.T) {
	l := newLab(fast())
	a := l.approve(t, []string{"10.77.0.5"}, 80)
	for name, bad := range map[string]model.Approval{"none": {}, "plan only": {Plan: a.Plan}, "revoked": func() model.Approval { b := a; b.Revoked = true; return b }()} {
		if _, _, err := scan(t.Context(), l, bad); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(n(l)) != 0 {
		t.Errorf("connections without approval: %v", n(l))
	}
}

// Another network appears in the middle of a run.
func TestNetworkChangeStopsRun(t *testing.T) {
	c := fast()
	c.Budget.AttemptsPerSecond = 20
	l := newLab(c)
	a := l.approve(t, []string{"10.77.0.0/26"}, 80, 81)
	var once sync.Once
	var changed time.Time
	l.net.Update(func(n *testnet.Net) {
		n.OnDial = func(netip.AddrPort) {
			if len(n.Dials()) >= 5 {
				once.Do(func() { n.Update(func(n *testnet.Net) { n.GateMAC = "02:00:00:00:00:ee" }); changed = time.Now() })
			}
		}
	})
	_, cov, err := scan(t.Context(), l, a)
	if !errors.Is(err, policy.ErrDenied) || !cov.Truncated {
		t.Errorf("%v %+v", err, cov.Truncated)
	}
	if d := time.Since(changed); d > time.Second {
		t.Errorf("stopped %s after the change", d)
	}
	if k := len(n(l)); k > 6 {
		t.Errorf("%d attempts, although the network changed after 5", k)
	}
}

// A silent connection is dropped when the network changes, not when it ends.
func TestNetworkChangeCancelsInFlight(t *testing.T) {
	c := fast()
	c.Budget.ConnectTimeout = 5 * time.Second
	l := newLab(c)
	l.net.Down("10.77.0.5")
	a := l.approve(t, []string{"10.77.0.5"}, 80)
	time.AfterFunc(200*time.Millisecond, func() { l.net.Update(func(n *testnet.Net) { n.Iface.Up, n.Iface.Scannable = false, false }) })
	start := time.Now()
	_, _, err := scan(t.Context(), l, a)
	if d := time.Since(start); !errors.Is(err, policy.ErrDenied) || d > 2500*time.Millisecond {
		t.Errorf("%v after %s", err, d)
	}
}

// The change happens during the very last attempt, when nothing follows that
// would notice.
func TestChangeDuringLastAttempt(t *testing.T) {
	for name, change := range map[string]func(*testnet.Net){
		"network": func(n *testnet.Net) { n.GateMAC = "02:00:00:00:00:ee" },
		"route": func(n *testnet.Net) {
			n.Routes[netip.MustParseAddr("10.77.0.5")] = model.RouteContext{Interface: "wg0", Source: netip.MustParseAddr("10.9.0.2")}
		},
	} {
		l := newLab(fast())
		l.net.Down("10.77.0.5")
		a := l.approve(t, []string{"10.77.0.5"}, 80)
		time.AfterFunc(100*time.Millisecond, func() { l.net.Update(change) })
		_, cov, err := scan(t.Context(), l, a)
		if !errors.Is(err, policy.ErrDenied) || cov.Complete() || cov.State("10.77.0.5", 80) != model.PortUntested {
			t.Errorf("%s: %v, complete %v, port %s", name, err, cov.Complete(), cov.State("10.77.0.5", 80))
		}
	}
}

func TestRouteWatchedInFlight(t *testing.T) {
	c := fast()
	c.Budget.ConnectTimeout = 5 * time.Second
	l := newLab(c)
	l.net.Down("10.77.0.5")
	a := l.approve(t, []string{"10.77.0.5"}, 80)
	time.AfterFunc(100*time.Millisecond, func() {
		l.net.Update(func(n *testnet.Net) {
			n.Routes[netip.MustParseAddr("10.77.0.5")] = model.RouteContext{Interface: "wg0", Source: netip.MustParseAddr("10.9.0.2")}
		})
	})
	start := time.Now()
	if _, _, err := scan(t.Context(), l, a); !errors.Is(err, policy.ErrDenied) || time.Since(start) > 2500*time.Millisecond {
		t.Errorf("%v after %s", err, time.Since(start))
	}
}

// The limit is reached while an open port is being identified.
func TestUnfinishedIdentificationIsPartial(t *testing.T) {
	c := fast()
	c.Budget.RunTimeout = time.Second
	l := newLab(c)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() // accepts in the backlog, never answers
	l.net.Serve("10.77.0.5:7777", ln.Addr().String())
	a := l.approve(t, []string{"10.77.0.5"}, 7777)
	_, cov, err := scan(t.Context(), l, a)
	if err != nil || cov.Complete() || !cov.Truncated || cov.Reason == "" || cov.State("10.77.0.5", 7777) != model.PortOpen {
		t.Errorf("%v %+v", err, cov)
	}
}

func TestPermanentNeighborIsNoEvidence(t *testing.T) {
	l := newLab(fast())
	l.net.Down("10.77.0.6")
	l.net.Update(func(n *testnet.Net) {
		n.Neigh = []model.Neighbor{{Address: netip.MustParseAddr("10.77.0.6"), MAC: "02:00:00:00:00:06", Interface: "test0", State: "permanent", Stale: true}}
	})
	_, cov, err := scan(t.Context(), l, l.approve(t, []string{"10.77.0.6"}, 80))
	if x, _ := cov.Target("10.77.0.6"); err != nil || x.Host != model.HostUnresponsive {
		t.Errorf("%v %+v", err, x)
	}
}

func TestUnconfirmedNetworkDoesNotStart(t *testing.T) {
	l := newLab(fast())
	a := l.approve(t, []string{"10.77.0.5"}, 80)
	l.net.Update(func(n *testnet.Net) { n.GateMAC = "" })
	if _, _, err := scan(t.Context(), l, a); !errors.Is(err, policy.ErrUnconfirmed) || len(n(l)) != 0 {
		t.Errorf("%v, %d connections", err, len(n(l)))
	}
}

func TestEmitErrorStopsRun(t *testing.T) {
	l := newLab(fast())
	l.net.Serve("10.77.0.5:22", ssh(t))
	a := l.approve(t, []string{"10.77.0.5"}, 22)
	full := errors.New("storage is full")
	if _, err := l.engine.Scan(t.Context(), a, func(model.Observation) error { return full }, nil); !errors.Is(err, full) {
		t.Errorf("%v", err)
	}
}

// After a denial the neighbour table may describe another network, so it must
// not turn an earlier silence into a device.
func TestNeighborsLeftAloneAfterDenial(t *testing.T) {
	c := fast()
	c.Budget.MaxConcurrent = 1
	l := newLab(c)
	l.net.Down("10.77.0.5")
	l.net.Down("10.77.0.6")
	l.net.Update(func(n *testnet.Net) {
		n.Neigh = []model.Neighbor{{Address: netip.MustParseAddr("10.77.0.5"), MAC: "02:00:00:00:00:05", Interface: "test0", State: "reachable"}}
		n.OnDial = func(a netip.AddrPort) {
			if a.Addr() == netip.MustParseAddr("10.77.0.6") {
				n.Update(func(n *testnet.Net) { n.GateMAC = "02:00:00:00:00:ee" })
			}
		}
	})
	obs, cov, err := scan(t.Context(), l, l.approve(t, []string{"10.77.0.5", "10.77.0.6"}, 80))
	if !errors.Is(err, policy.ErrDenied) || cov.State("10.77.0.5", 80) != model.PortNoResponse || len(obs) != 0 {
		t.Errorf("%v %+v %+v", err, cov.Targets, obs)
	}
}

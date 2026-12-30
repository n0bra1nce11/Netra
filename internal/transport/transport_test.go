package transport_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/budget"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/testnet"
	"github.com/n0bra1nce11/Netra/internal/transport"
)

func listener(t *testing.T) string {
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
			defer c.Close()
		}
	}()
	return l.Addr().String()
}

func setup(t *testing.T, c config.Config) (*testnet.Net, *transport.Guarded, model.Approval) {
	t.Helper()
	n := testnet.New()
	p := policy.New(n, c, time.Now)
	plan, err := p.Preview(t.Context(), model.Scope{Interface: "test0", Targets: []string{"10.77.0.0/28"},
		Hostnames: []model.HostMapping{{Name: "app.test", Address: netip.MustParseAddr("10.77.0.5")}}},
		model.Profile{Name: "t", Ports: []uint16{80, 81}, Methods: []model.Method{model.MethodTCPConnect}})
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Authorize(plan, model.Acknowledgement{Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	return n, transport.New(p, budget.New(c.Budget), n.Dial), a
}

func at(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestNoDialOutsideScope(t *testing.T) {
	n, g, a := setup(t, config.Default())
	n.Serve("10.77.0.5:80", listener(t))
	c, err := g.Dial(t.Context(), a, at("10.77.0.5:80"))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	before := len(n.Dials())
	for _, bad := range []string{"10.77.0.5:82", "10.77.0.99:80", "8.8.8.8:80", "127.0.0.1:80", "[::1]:80"} {
		if _, err := g.Dial(t.Context(), a, at(bad)); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if _, err := g.Dial(t.Context(), model.Approval{}, at("10.77.0.5:80")); !errors.Is(err, policy.ErrDenied) {
		t.Errorf("no approval: %v", err)
	}
	if d := len(n.Dials()) - before; d != 0 {
		t.Errorf("%d connections were attempted outside the scope", d)
	}
}

// The route changes while the connection waits for its turn.
func TestRouteRechecked(t *testing.T) {
	c := config.Default()
	c.Budget.AttemptsPerSecond = 2
	n, g, a := setup(t, c)
	if _, err := g.Dial(t.Context(), a, at("10.77.0.5:80")); transport.Classify(err) != model.PortClosed {
		t.Fatal(err)
	}
	done := make(chan error)
	go func() { _, err := g.Dial(context.Background(), a, at("10.77.0.6:80")); done <- err }()
	time.Sleep(100 * time.Millisecond)
	n.Update(func(n *testnet.Net) { n.GateMAC = "02:00:00:00:00:ee" })
	if err := <-done; !errors.Is(err, policy.ErrDenied) {
		t.Errorf("%v", err)
	}
	if len(n.Dials()) != 1 {
		t.Errorf("dialled after the network changed: %v", n.Dials())
	}
}

func TestClassify(t *testing.T) {
	n, g, a := setup(t, config.Default())
	n.Silence("10.77.0.6:80")
	if _, err := g.Dial(t.Context(), a, at("10.77.0.5:80")); transport.Classify(err) != model.PortClosed {
		t.Errorf("refused: %v", err)
	}
	start := time.Now()
	if _, err := g.Dial(t.Context(), a, at("10.77.0.6:80")); transport.Classify(err) != model.PortNoResponse {
		t.Errorf("silent: %v", err)
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 3*time.Second {
		t.Errorf("connect timeout took %s, want 1s", d)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := g.Dial(ctx, a, at("10.77.0.5:80")); transport.Classify(err) != model.PortUntested {
		t.Errorf("cancelled: %v", err)
	}
}

func TestDNSPinnedAndRejectUnapproved(t *testing.T) {
	n, g, a := setup(t, config.Default())
	got, err := g.ResolveApproved(t.Context(), a, "APP.test")
	if err != nil || len(got) != 1 || got[0].String() != "10.77.0.5" {
		t.Errorf("%v %v", got, err)
	}
	for _, h := range []string{"other.test", "localhost", "", "10.77.0.5", "app.test.evil.test"} {
		if got, err := g.ResolveApproved(t.Context(), a, h); err == nil {
			t.Errorf("%q resolved to %v", h, got)
		}
	}
	if len(n.Dials()) != 0 {
		t.Error("resolving made a connection")
	}
}

func TestSimultaneousJobsShareBudget(t *testing.T) {
	c := config.Default()
	c.Budget.AttemptsPerSecond = 10
	_, g, a := setup(t, c)
	var wg sync.WaitGroup
	start := time.Now()
	for job := range 3 { // three jobs, seven attempts each
		run := g.ForRun(a.Plan.Budget)
		wg.Go(func() {
			for i := range 7 {
				run.Dial(t.Context(), a, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 77, 0, byte(1 + (i+job*3)%14)}), 80))
			}
			if run.Connections() != 7 {
				t.Errorf("run counted %d connections, want 7", run.Connections())
			}
		})
	}
	wg.Wait()
	if d := time.Since(start); d < 1900*time.Millisecond {
		t.Errorf("21 attempts at 10 per second took only %s", d)
	}
	if g.Connections() != 21 {
		t.Errorf("counted %d, want 21", g.Connections())
	}
}

// Every attempt costs budget, whatever its outcome: there is no free retry.
func TestRetryCounts(t *testing.T) {
	n, g, a := setup(t, config.Default())
	for range 3 {
		g.Dial(t.Context(), a, at("10.77.0.5:80"))
	}
	if g.Connections() != 3 || len(n.Dials()) != 3 {
		t.Errorf("counted %d of %d attempts", g.Connections(), len(n.Dials()))
	}
}

func TestCloseReleasesOnce(t *testing.T) {
	c := config.Default()
	c.Budget.MaxConcurrent = 1
	n, g, a := setup(t, c)
	n.Serve("10.77.0.5:80", listener(t))
	for range 3 {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		conn, err := g.Dial(ctx, a, at("10.77.0.5:80"))
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		conn.Close()
	}
}

// A refused attempt must give its slots back, or a host's fifth closed port
// would wait for ever.
func TestFailedDialReleases(t *testing.T) {
	c := config.Default()
	c.Budget.AttemptsPerSecond, c.Budget.MaxConcurrent = 50, 2
	_, g, a := setup(t, c)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for i := range 12 {
		if _, err := g.Dial(ctx, a, at("10.77.0.5:80")); transport.Classify(err) != model.PortClosed {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
}

func TestRunLimitsApply(t *testing.T) {
	_, g, a := setup(t, config.Default())
	b := a.Plan.Budget
	b.AttemptsPerSecond = 5
	run := g.ForRun(b)
	start := time.Now()
	for range 6 {
		run.Dial(t.Context(), a, at("10.77.0.5:80"))
	}
	if d := time.Since(start); d < 950*time.Millisecond {
		t.Errorf("6 attempts at 5 per second took %s", d)
	}
}

func TestClassifyErrors(t *testing.T) {
	for err, want := range map[error]model.PortState{
		syscall.EHOSTUNREACH: model.PortNoResponse, syscall.ENETUNREACH: model.PortNoResponse, syscall.EMFILE: model.PortError,
		syscall.EPERM: model.PortError, syscall.ECONNRESET: model.PortClosed, nil: model.PortOpen,
	} {
		if got := transport.Classify(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
}

// The system dialer, against this computer only.
func TestSystemDialerFailsClosed(t *testing.T) {
	l := listener(t)
	r := model.RouteContext{Interface: "no-such-if0", Source: netip.MustParseAddr("127.0.0.1")}
	if c, err := transport.SystemDial(t.Context(), r, at(l)); err == nil {
		c.Close()
		t.Error("connected although the interface does not exist")
	}
	r = model.RouteContext{Interface: "lo", Source: netip.MustParseAddr("127.0.0.1"), Local: true}
	c, err := transport.SystemDial(t.Context(), r, at(l))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestNoImplicitExternalResolverOrProxy(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy"} {
		t.Setenv(k, "http://127.0.0.1:9")
	}
	n, g, a := setup(t, config.Default())
	n.Serve("10.77.0.5:80", listener(t))
	c, err := g.Dial(t.Context(), a, at("10.77.0.5:80"))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if d := n.Dials(); len(d) != 1 || d[0] != at("10.77.0.5:80") {
		t.Errorf("dialled %v", d)
	}
}

// The connection comes from the approved address, not from one the kernel
// would choose.
func TestApprovedSourceAddress(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := transport.SystemDial(t.Context(), model.RouteContext{Interface: "lo", Source: netip.MustParseAddr("127.0.0.77"), Local: true}, at(l.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if from := s.RemoteAddr().(*net.TCPAddr).IP.String(); from != "127.0.0.77" {
		t.Errorf("connected from %s", from)
	}
}

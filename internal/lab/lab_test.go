// Package lab holds the tests that need a real kernel network stack. They run
// inside the isolated namespaces of scripts/lab.sh ("make lab").
package lab

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/budget"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/discovery"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/platform"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/transport"
)

func needLab(t *testing.T) {
	t.Helper()
	if os.Getenv("NETRA_IN_LAB") != "1" {
		t.Skip("needs the isolated lab: run make lab")
	}
}

type trace struct {
	Seen map[string]int `json:"seen"`
	Syns int            `json:"syns"`
	Peak int            `json:"peak_syn_per_second"`
}

func fixture(t *testing.T, path string) (tr trace) {
	t.Helper()
	c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", os.Getenv("NETRA_FIXTURE"))
	}}}
	r, err := c.Get("http://fixture" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if path == "/trace" {
		if err := json.NewDecoder(r.Body).Decode(&tr); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

func engine() (*policy.Policy, *discovery.Engine) {
	sys, c := platform.New(), config.Default()
	p := policy.New(sys, c, time.Now)
	return p, discovery.New(transport.New(p, budget.New(c.Budget), transport.SystemDial), sys)
}

func approve(t *testing.T, p *policy.Policy, s model.Scope, ports ...uint16) model.Approval {
	t.Helper()
	plan, err := p.Preview(t.Context(), s, model.Profile{Name: "lab", Ports: ports, Methods: model.ActiveMethods})
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Authorize(plan, model.Acknowledgement{Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func sh(t *testing.T, args ...string) {
	t.Helper()
	if b, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v: %s", args, err, b)
	}
}

// useNetwork makes the kernel learn the gateway's hardware address, as any
// ordinary use of a network does.
func useNetwork(t *testing.T) {
	t.Helper()
	if c, err := net.DialTimeout("tcp", "10.77.0.1:9", time.Second); err == nil {
		c.Close()
	}
}

func TestLabScan(t *testing.T) {
	needLab(t)
	p, e := engine()
	sh(t, "ip", "neigh", "flush", "dev", "lab0")
	if _, err := p.Preview(t.Context(), model.Scope{Interface: "lab0", Targets: []string{"10.77.0.5"}}, model.Profile{Ports: []uint16{22}, Methods: model.ActiveMethods}); !errors.Is(err, policy.ErrUnidentified) {
		t.Errorf("a network with an unknown gateway: %v", err)
	}
	useNetwork(t)
	fixture(t, "/reset")
	a := approve(t, p, model.Scope{Interface: "lab0", Targets: []string{"10.77.0.0/28", "10.88.0.5"}, Exclusions: []string{"10.77.0.6"}, AllowRouted: true}, 22, 25, 18080, 18443)
	if tr := fixture(t, "/trace"); tr.Syns != 0 || len(tr.Seen) != 0 {
		t.Errorf("preview and approval sent packets: %v", tr.Seen)
	}
	var obs []model.Observation
	cov, err := e.Scan(t.Context(), a, func(o model.Observation) error { obs = append(obs, o); return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cov.Complete() {
		t.Errorf("incomplete: %+v", cov)
	}
	found := map[string]string{}
	for _, o := range obs {
		switch {
		case o.Web != nil:
			found[o.Address] += " " + o.Web.Scheme + ":" + o.Web.Title
			if c := o.Web.Certificate; c != nil && !c.Expired {
				t.Error("expired certificate not noticed")
			}
		case o.Service != nil:
			found[o.Address] += " " + o.Service.Name
		case o.MAC != "":
			found[o.Address] += " " + o.MAC
		}
	}
	for addr, want := range map[string][]string{
		"10.77.0.5": {"ssh", "smtp", "http:Build board", "https:Old portal", "02:00:00:00:00:01"},
		"10.88.0.5": {"http:Routed wiki"},
		"10.77.0.2": {"02:00:00:00:00:02"},
	} {
		for _, w := range want {
			if !strings.Contains(found[addr], w) {
				t.Errorf("%s: %q lacks %q", addr, found[addr], w)
			}
		}
	}
	if strings.Contains(found["10.88.0.5"], "02:00") {
		t.Error("a routed address was given the gateway's hardware address")
	}
	tr := fixture(t, "/trace")
	allowed := map[string]bool{}
	for _, x := range a.Plan.Targets {
		for _, port := range []string{"22", "25", "18080", "18443"} {
			allowed["tcp "+x.Address.String()+":"+port] = true
		}
		allowed["arp "+x.Address.String()] = true
	}
	for k := range tr.Seen {
		if !allowed[k] {
			t.Errorf("packet outside the approved plan: %s", k)
		}
	}
	if tr.Peak > 21 { // one more than the rate, for arrival jitter
		t.Errorf("%d attempts within a second", tr.Peak)
	}
	t.Logf("%d SYNs, at most %d in any second; %d connections counted", tr.Syns, tr.Peak, cov.Connections)
}

// The approved address becomes reachable by another way in the middle of a
// run; nothing may follow it there.
func TestLabRouteChange(t *testing.T) {
	needLab(t)
	useNetwork(t)
	p, e := engine()
	a := approve(t, p, model.Scope{Interface: "lab0", Targets: []string{"10.88.0.0/26"}, AllowRouted: true}, 81, 82, 83, 84)
	sh(t, "ip", "link", "add", "alt0", "type", "dummy")
	sh(t, "ip", "addr", "add", "10.99.0.2/24", "dev", "alt0")
	sh(t, "ip", "link", "set", "alt0", "up")
	defer sh(t, "ip", "link", "del", "alt0")
	var changed time.Time
	time.AfterFunc(700*time.Millisecond, func() { changed = time.Now(); sh(t, "ip", "route", "add", "10.88.0.0/24", "dev", "alt0") })
	_, err := e.Scan(t.Context(), a, func(model.Observation) error { return nil }, nil)
	d := time.Since(changed)
	if !errors.Is(err, policy.ErrDenied) || d > time.Second {
		t.Errorf("%v, %s after the change", err, d)
	}
	t.Logf("stopped %s after the route changed: %v", d, err)
	b, _ := os.ReadFile("/sys/class/net/alt0/statistics/tx_packets")
	if n := strings.TrimSpace(string(b)); n != "0" {
		t.Errorf("%s packets left on the interface the route changed to", n)
	}
}

// Bound to the approved interface, a connection cannot leave by another one
// even if the check were bypassed.
func TestLabBindFailsClosed(t *testing.T) {
	needLab(t)
	sh(t, "ip", "link", "add", "alt1", "type", "dummy")
	defer sh(t, "ip", "link", "del", "alt1")
	sh(t, "ip", "link", "set", "alt1", "up")
	fixture(t, "/reset")
	r := model.RouteContext{Interface: "alt1", Source: a4("10.77.0.2")}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if c, err := transport.SystemDial(ctx, r, ap("10.77.0.5:22")); err == nil {
		c.Close()
		t.Error("connected through an interface that was not the approved one")
	}
	if tr := fixture(t, "/trace"); tr.Syns != 0 {
		t.Errorf("packets left through lab0: %v", tr.Seen)
	}
}

func a4(s string) netip.Addr     { return netip.MustParseAddr(s) }
func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

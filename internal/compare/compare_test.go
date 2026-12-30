package compare

import (
	"reflect"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

type side struct {
	run model.Run
	obs []model.Observation
}

func mk(id string, targets ...model.TargetCoverage) *side {
	return &side{run: model.Run{ID: id, Source: model.SourceNative, FinishedAt: time.Unix(1800000000, 0), NetworkID: "n",
		Coverage: model.Coverage{NetworkID: "n", Interface: "eth0", Methods: model.ActiveMethods, Targets: targets}}}
}

func (s *side) svc(addr string, port uint16, name, version string) *side {
	s.obs = append(s.obs, model.Observation{ID: "s", Kind: model.KindService, Address: addr, Port: port, Protocol: "tcp", State: model.PortOpen,
		Service: &model.ServiceHint{Name: name, Version: version, Confidence: model.ConfidenceObserved}})
	return s
}

func (s *side) web(addr string, port uint16, title, fp string) *side {
	w := &model.WebEvidence{Scheme: "https", Status: 200, Title: title}
	if fp != "" {
		w.Certificate = &model.Certificate{Fingerprint: fp}
	}
	s.obs = append(s.obs, model.Observation{ID: "w", Kind: model.KindWeb, Address: addr, Port: port, Protocol: "tcp", State: model.PortOpen, Web: w})
	return s
}

func (s *side) mac(addr, mac string) *side {
	s.obs = append(s.obs, model.Observation{ID: "h", Kind: model.KindHost, Address: addr, MAC: mac, Host: model.HostReachable})
	return s
}

const ip = "10.0.0.5"

func tc(host model.HostState, open, closed, silent, untested []uint16) model.TargetCoverage {
	return model.TargetCoverage{Address: ip, Host: host, Open: open, Closed: closed, NoResponse: silent, Untested: untested}
}

func p(x ...uint16) []uint16 { return x }

func diff(t *testing.T, a, b *side) []model.Change {
	t.Helper()
	c, err := Compare(a.run, b.run, a.obs, b.obs)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range c {
		if x.ID == "" || x.Detail == "" || x.BeforeRunID != "a" || x.AfterRunID != "b" || x.DetectedAt.IsZero() {
			t.Errorf("incomplete change %+v", x)
		}
	}
	return c
}

func only(t *testing.T, c []model.Change, k model.ChangeKind, subject string) model.Change {
	t.Helper()
	if len(c) != 1 || c[0].Kind != k || c[0].Subject != subject {
		t.Fatalf("got %+v, want one %s of a %s", c, k, subject)
	}
	return c[0]
}

func TestNewObservedService(t *testing.T) {
	a := mk("a", tc(model.HostReachable, p(22), p(80), nil, nil)).svc(ip, 22, "ssh", "")
	b := mk("b", tc(model.HostReachable, p(22, 80), nil, nil, nil)).svc(ip, 22, "ssh", "").svc(ip, 80, "http", "")
	only(t, diff(t, a, b), model.ChangeNew, "service")
	// Open now, but nobody looked before: that is not news about the network.
	a = mk("a", tc(model.HostReachable, p(22), nil, nil, p(80))).svc(ip, 22, "ssh", "")
	only(t, diff(t, a, b), model.ChangeFirstTested, "service")
	if c := diff(t, b2(b, "a"), b); len(c) != 0 {
		t.Errorf("equal runs differ: %+v", c)
	}
}

func b2(s *side, id string) *side { c := *s; c.run.ID = id; return &c }

func TestPartialNeverRemoved(t *testing.T) {
	a := mk("a", tc(model.HostReachable, p(22, 80), nil, nil, nil)).svc(ip, 22, "ssh", "").svc(ip, 80, "http", "")
	b := mk("b", tc(model.HostReachable, p(22), nil, nil, p(80))).svc(ip, 22, "ssh", "")
	b.run.Coverage.Truncated = true
	only(t, diff(t, a, b), model.ChangeUnknown, "service")
	b = mk("b", tc(model.HostReachable, p(22), p(80), nil, nil)).svc(ip, 22, "ssh", "")
	only(t, diff(t, a, b), model.ChangeRefused, "service")
}

func TestDifferentScopeUnknown(t *testing.T) {
	other := model.TargetCoverage{Address: "10.0.0.6", Host: model.HostReachable, Closed: p(80)}
	a := mk("a", tc(model.HostReachable, p(80), nil, nil, nil), other).svc(ip, 80, "http", "")
	b := mk("b", other)
	c := diff(t, a, b)
	if len(c) == 0 {
		t.Fatal("what is no longer covered must be reported as unknown")
	}
	for _, x := range c {
		if x.Kind != model.ChangeUnknown {
			t.Errorf("%+v", x)
		}
	}
	b.run.Coverage.NetworkID = "m"
	if _, err := Compare(a.run, b.run, a.obs, b.obs); err == nil {
		t.Error("compared different networks")
	}
}

func TestNoResponseNotDisconnected(t *testing.T) {
	a := mk("a", tc(model.HostReachable, p(80), nil, nil, nil)).svc(ip, 80, "http", "").mac(ip, "")
	b := mk("b", tc(model.HostUnresponsive, nil, nil, p(80), nil))
	c := diff(t, a, b)
	if len(c) != 2 {
		t.Fatalf("%+v", c)
	}
	for _, x := range c {
		if x.Kind != model.ChangeNoResponse {
			t.Errorf("%+v", x)
		}
	}
}

func TestIPReuseNoFalseRemoval(t *testing.T) {
	a := mk("a", tc(model.HostReachable, p(80), nil, nil, nil)).svc(ip, 80, "http", "").mac(ip, "02:00:00:00:00:01")
	b := mk("b", tc(model.HostReachable, nil, p(80), nil, nil)).mac(ip, "02:00:00:00:00:02")
	c := diff(t, a, b)
	if len(c) != 2 || c[0].Kind != model.ChangeIdentity || c[1].Kind != model.ChangeUnknown {
		t.Errorf("a service of a possibly different device was reported as gone: %+v", c)
	}
}

func TestChangedMetadata(t *testing.T) {
	cov := tc(model.HostReachable, p(443), nil, nil, nil)
	a := mk("a", cov).svc(ip, 443, "https", "").web(ip, 443, "Wiki", "f1")
	b := mk("b", cov).svc(ip, 443, "https", "").web(ip, 443, "Wiki 2", "f2")
	c := only(t, diff(t, a, b), model.ChangeChanged, "web")
	if c.Before == "" || c.After == "" || c.Before == c.After {
		t.Errorf("%+v", c)
	}
	a = mk("a", cov).svc(ip, 443, "ssh", "9.6")
	b = mk("b", cov).svc(ip, 443, "ssh", "9.7")
	only(t, diff(t, a, b), model.ChangeChanged, "service")
	// The service was not identified this time; that is not a change.
	b = mk("b", cov).svc(ip, 443, "", "")
	b.obs[0].Service.Confidence = model.ConfidenceInferred
	if c := diff(t, a, b); len(c) != 0 {
		t.Errorf("%+v", c)
	}
}

func TestDeterministic(t *testing.T) {
	a := mk("a", tc(model.HostReachable, p(1, 2, 3), nil, nil, nil)).svc(ip, 1, "x", "").svc(ip, 2, "x", "").svc(ip, 3, "x", "")
	b := mk("b", tc(model.HostReachable, nil, p(1, 2, 3), nil, nil))
	first := diff(t, a, b)
	for range 20 {
		if !reflect.DeepEqual(first, diff(t, a, b)) {
			t.Fatal("the result depends on the run")
		}
	}
}

func TestHostStatementsNeedTheRightPorts(t *testing.T) {
	full := func(id string) *side {
		return mk(id, tc(model.HostReachable, p(80), nil, p(21), nil)).svc(ip, 80, "http", "")
	}
	hosts := func(c []model.Change) (out []model.ChangeKind) {
		for _, x := range c {
			if x.Subject == "host" {
				out = append(out, x.Kind)
			}
		}
		return out
	}
	part := tc(model.HostUnresponsive, nil, nil, p(21), p(80))
	if h := hosts(diff(t, full("a"), mk("b", part))); len(h) != 1 || h[0] != model.ChangeUnknown {
		t.Errorf("port 80 was not tried: %v", h)
	}
	if h := hosts(diff(t, mk("a", part), full("b"))); len(h) != 1 || h[0] != model.ChangeFirstTested {
		t.Errorf("port 80 had not been tried: %v", h)
	}
	failed := tc(model.HostUnknown, nil, nil, nil, nil)
	failed.Errors = p(21, 80)
	if h := hosts(diff(t, mk("a", failed), full("b"))); len(h) != 1 || h[0] != model.ChangeFirstTested {
		t.Errorf("every attempt had failed here: %v", h)
	}
}

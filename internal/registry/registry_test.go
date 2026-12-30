package registry

import (
	"fmt"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

var t0 = time.Unix(1800000000, 0).UTC()

type scan struct {
	run model.Run
	obs []model.Observation
}

func newScan(i int, network string) *scan {
	at := t0.Add(time.Duration(i) * time.Hour)
	return &scan{run: model.Run{ID: fmt.Sprintf("r%d", i), Source: model.SourceNative, NetworkID: network, FinishedAt: at,
		Coverage: model.Coverage{NetworkID: network, Methods: model.ActiveMethods}}}
}

func (s *scan) ev() model.Evidence { return model.Evidence{ObservedAt: s.run.FinishedAt} }

func (s *scan) host(addr, mac string, c model.TargetCoverage) *scan {
	c.Address, c.Host = addr, model.HostReachable
	if len(c.Open)+len(c.Closed) == 0 {
		c.Host = model.HostUnresponsive
	} else {
		s.obs = append(s.obs, model.Observation{Kind: model.KindHost, Address: addr, MAC: mac, Host: model.HostReachable, Evidence: s.ev()})
	}
	s.run.Coverage.Targets = append(s.run.Coverage.Targets, c)
	return s
}

func (s *scan) web(addr string, port uint16, host, title string) *scan {
	s.obs = append(s.obs, model.Observation{Kind: model.KindService, Address: addr, Port: port, Protocol: "tcp", State: model.PortOpen, Service: &model.ServiceHint{Name: "http"}, Evidence: s.ev()},
		model.Observation{Kind: model.KindWeb, Address: addr, Port: port, Hostname: host, Protocol: "tcp", State: model.PortOpen, Web: &model.WebEvidence{Scheme: "http", Title: title}, Evidence: s.ev()})
	return s
}

func open80() model.TargetCoverage { return model.TargetCoverage{Open: []uint16{80}} }

func TestSameIPNewDeviceUncertain(t *testing.T) {
	a := newScan(1, "n").host("10.0.0.5", "00:11:22:00:00:01", open80()).web("10.0.0.5", 80, "", "A")
	inv := Apply(Inventory{}, a.run, a.obs)
	if len(inv.Devices) != 1 || inv.Devices[0].ID == "" || inv.Devices[0].ID == "10.0.0.5" {
		t.Fatalf("%+v", inv.Devices)
	}
	first := inv.Devices[0]
	first.Label = "printer"
	inv.Devices[0] = first
	b := newScan(2, "n").host("10.0.0.5", "00:11:22:00:00:02", open80()).web("10.0.0.5", 80, "", "B")
	inv = Apply(inv, b.run, b.obs)
	if len(inv.Devices) != 2 {
		t.Fatalf("%+v", inv.Devices)
	}
	old, now := inv.Devices[0], inv.Devices[1]
	if !old.Superseded || old.Label != "printer" || !old.LastSeen.Equal(first.LastSeen) {
		t.Errorf("the earlier device was changed: %+v", old)
	}
	if now.ID == old.ID || !now.Uncertain || now.IdentityNote == "" || now.Label != "" {
		t.Errorf("%+v", now)
	}
	if len(inv.Services) != 2 || inv.Services[0].DeviceID != old.ID || inv.Services[1].DeviceID != now.ID {
		t.Errorf("services moved to another device: %+v", inv.Services)
	}
}

func TestMACRandomization(t *testing.T) {
	a := newScan(1, "n").host("10.0.0.5", "02:11:22:00:00:01", open80())
	inv := Apply(Inventory{}, a.run, a.obs)
	if !inv.Devices[0].RandomizedMAC || !inv.Devices[0].Uncertain {
		t.Errorf("%+v", inv.Devices[0])
	}
	// The same hardware address at another IP address is a hint, not a merge.
	b := newScan(2, "n").host("10.0.0.9", "00:11:22:00:00:01", open80())
	inv = Apply(Inventory{}, b.run, b.obs)
	c := newScan(3, "n").host("10.0.0.10", "00:11:22:00:00:01", open80())
	inv = Apply(inv, c.run, c.obs)
	if len(inv.Devices) != 2 || inv.Devices[1].PossiblyDevice != inv.Devices[0].ID {
		t.Errorf("%+v", inv.Devices)
	}
	// Without a hardware address only the IP address matches, and it says so.
	d := newScan(4, "n").host("10.0.0.10", "", open80())
	inv = Apply(inv, d.run, d.obs)
	if len(inv.Devices) != 2 || !inv.Devices[1].Uncertain || inv.Devices[1].MAC == "" {
		t.Errorf("%+v", inv.Devices)
	}
}

func TestDifferentNetworkNoMerge(t *testing.T) {
	a := newScan(1, "home").host("10.0.0.5", "00:11:22:00:00:01", open80()).web("10.0.0.5", 80, "", "A")
	b := newScan(2, "office").host("10.0.0.5", "00:11:22:00:00:01", open80()).web("10.0.0.5", 80, "", "A")
	inv := Apply(Inventory{}, a.run, a.obs)
	inv = Apply(inv, b.run, b.obs)
	if len(inv.Devices) != 2 || len(inv.Services) != 2 || len(inv.Endpoints) != 2 || inv.Devices[0].Superseded || inv.Devices[1].PossiblyDevice != "" {
		t.Errorf("%+v", inv.Devices)
	}
	im := newScan(3, "")
	im.run.Source = model.SourceImport
	im.host("10.0.0.5", "", open80())
	if got := Apply(inv, im.run, im.obs); len(got.Devices) != 2 || !got.Devices[0].LastSeen.Equal(inv.Devices[0].LastSeen) {
		t.Error("an import changed the live inventory")
	}
}

func TestDifferentVhostsSameIP(t *testing.T) {
	a := newScan(1, "n").host("10.0.0.5", "", open80()).web("10.0.0.5", 80, "", "Default").web("10.0.0.5", 80, "wiki.test", "Wiki").web("10.0.0.5", 80, "ci.test", "CI")
	inv := Apply(Inventory{}, a.run, a.obs)
	if len(inv.Endpoints) != 3 || len(inv.Services) != 1 {
		t.Fatalf("%d endpoints, %d services", len(inv.Endpoints), len(inv.Services))
	}
	if u := inv.Endpoints[1].URL; u != "http://wiki.test/" {
		t.Errorf("%s", u)
	}
	ids := []string{inv.Endpoints[0].ID, inv.Endpoints[1].ID, inv.Endpoints[2].ID}
	inv = Apply(inv, a.run, a.obs)
	for i, e := range inv.Endpoints {
		if e.ID != ids[i] || len(inv.Endpoints) != 3 {
			t.Errorf("identity is not stable")
		}
	}
}

func TestStateFollowsCoverage(t *testing.T) {
	a := newScan(1, "n").host("10.0.0.5", "", model.TargetCoverage{Open: []uint16{80, 81}}).web("10.0.0.5", 80, "", "A").web("10.0.0.5", 81, "", "B")
	inv := Apply(Inventory{}, a.run, a.obs)
	for _, c := range []struct {
		cov  model.TargetCoverage
		want model.PortState
		host model.HostState
	}{
		{model.TargetCoverage{Closed: []uint16{80}}, model.PortClosed, model.HostReachable},
		{model.TargetCoverage{NoResponse: []uint16{80}}, model.PortNoResponse, model.HostUnresponsive},
	} {
		b := newScan(2, "n").host("10.0.0.5", "", c.cov)
		got := Apply(inv, b.run, b.obs)
		if len(got.Devices) != 1 || len(got.Services) != 2 || len(got.Endpoints) != 2 {
			t.Fatalf("records disappeared: %+v", got)
		}
		s, untested := got.Services[0], got.Services[1]
		if s.State != c.want || !s.LastSeen.Equal(a.run.FinishedAt) || !s.LastChecked.Equal(b.run.FinishedAt) || got.Endpoints[0].State != c.want {
			t.Errorf("%+v", s)
		}
		if untested.State != model.PortOpen || !untested.LastChecked.Equal(a.run.FinishedAt) {
			t.Errorf("a port that was not tested changed: %+v", untested)
		}
		if got.Devices[0].State != c.host {
			t.Errorf("host %s, want %s", got.Devices[0].State, c.host)
		}
	}
	if inv.Services[0].State != model.PortOpen {
		t.Error("Apply changed its input")
	}
}

func TestSuggestLinks(t *testing.T) {
	e := []model.Endpoint{
		{ID: "a", Address: "10.0.0.5", Port: 80, Web: model.WebEvidence{Title: "Build board"}},
		{ID: "b", Address: "10.0.0.6", Port: 80, Web: model.WebEvidence{Title: "Build board"}},
		{ID: "c", Address: "10.0.0.7", Port: 443, Web: model.WebEvidence{Certificate: &model.Certificate{Fingerprint: "f"}}},
		{ID: "d", Address: "10.0.0.8", Port: 443, Web: model.WebEvidence{Certificate: &model.Certificate{Fingerprint: "f"}}},
		{ID: "e", Web: model.WebEvidence{Title: "404 Not Found"}}, {ID: "f", Web: model.WebEvidence{Title: "404 Not Found"}},
		{ID: "g"}, {ID: "h"},
	}
	s := SuggestLinks(e)
	if len(s) != 2 {
		t.Fatalf("%+v", s)
	}
	for _, x := range s {
		if x.Confidence != model.ConfidenceInferred || x.Reason == "" || len(x.EndpointIDs) != 2 {
			t.Errorf("%+v", x)
		}
	}
}

func TestPartialRunDoesNotSilenceDevice(t *testing.T) {
	r := func(id string, tc model.TargetCoverage) model.Run {
		tc.Address = "10.0.0.5"
		return model.Run{ID: id, Source: model.SourceNative, NetworkID: "n", FinishedAt: time.Now(), Coverage: model.Coverage{NetworkID: "n", Methods: model.ActiveMethods, Targets: []model.TargetCoverage{tc}}}
	}
	ev := model.Evidence{ObservedAt: time.Now()}
	inv := Apply(Inventory{}, r("1", model.TargetCoverage{Host: model.HostReachable, Open: []uint16{80}}), []model.Observation{
		{Kind: model.KindHost, Address: "10.0.0.5", Host: model.HostReachable, Evidence: ev},
		{Kind: model.KindService, Address: "10.0.0.5", Port: 80, Protocol: "tcp", State: model.PortOpen, Evidence: ev}})
	inv = Apply(inv, r("2", model.TargetCoverage{Host: model.HostUnresponsive, NoResponse: []uint16{21}, Untested: []uint16{80}}), nil)
	if inv.Devices[0].State != model.HostReachable {
		t.Errorf("%s, though the port it answered on was not tried", inv.Devices[0].State)
	}
	inv = Apply(inv, r("3", model.TargetCoverage{Host: model.HostUnresponsive, NoResponse: []uint16{80}}), nil)
	if inv.Devices[0].State != model.HostUnresponsive {
		t.Errorf("%s", inv.Devices[0].State)
	}
}

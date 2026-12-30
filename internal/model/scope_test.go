package model

import (
	"testing"
	"time"
)

func validEvidence() Evidence {
	return Evidence{Method: MethodTCPConnect, Source: SourceNative, ObservedAt: time.Unix(1700000000, 0).UTC(),
		ScopeDigest: "d", Vantage: "10.0.0.2 via eth0", Confidence: ConfidenceObserved}
}

func TestInvalidEvidence(t *testing.T) {
	if err := validEvidence().Validate(); err != nil {
		t.Fatalf("valid evidence rejected: %v", err)
	}
	for name, spoil := range map[string]func(*Evidence){
		"method":     func(e *Evidence) { e.Method = "" },
		"bad method": func(e *Evidence) { e.Method = "telepathy" },
		"time":       func(e *Evidence) { e.ObservedAt = time.Time{} },
		"scope":      func(e *Evidence) { e.ScopeDigest = "" },
		"vantage":    func(e *Evidence) { e.Vantage = "" },
		"source":     func(e *Evidence) { e.Source = "" },
		"confidence": func(e *Evidence) { e.Confidence = "certain" },
	} {
		e := validEvidence()
		spoil(&e)
		if e.Validate() == nil {
			t.Errorf("%s: invalid evidence accepted", name)
		}
	}
}

func coverage() Coverage {
	return Coverage{NetworkID: "n1", Interface: "eth0", Methods: []Method{MethodTCPConnect},
		Targets: []TargetCoverage{{Address: "10.0.0.5", Open: []uint16{80}, Closed: []uint16{22}, NoResponse: []uint16{443}, Untested: []uint16{8080}}}}
}

func TestUnknownNotAbsent(t *testing.T) {
	c := coverage()
	for port, want := range map[uint16]PortState{80: PortOpen, 22: PortClosed, 443: PortNoResponse, 8080: PortUntested, 9: PortUntested} {
		if got := c.State("10.0.0.5", port); got != want {
			t.Errorf("port %d: %s, want %s", port, got, want)
		}
	}
	if got := c.State("10.0.0.6", 80); got != PortUntested {
		t.Errorf("address outside the run: %s, want untested", got)
	}
	// Only an answer says anything about a port.
	for s, want := range map[PortState]bool{PortOpen: true, PortClosed: true, PortNoResponse: false, PortUntested: false, PortError: false} {
		if s.Conclusive() != want {
			t.Errorf("%s.Conclusive() = %v", s, !want)
		}
	}
	var zero HostState
	if zero.Known() {
		t.Error("the zero host state must not count as known")
	}
}

func TestCanCompare(t *testing.T) {
	a := coverage()
	if !a.CanCompare(coverage()) {
		t.Error("equal coverage must compare")
	}
	for name, spoil := range map[string]func(*Coverage){
		"network":          func(c *Coverage) { c.NetworkID = "n2" },
		"unknown network":  func(c *Coverage) { c.NetworkID = "" },
		"interface":        func(c *Coverage) { c.Interface = "wlan0" },
		"no shared method": func(c *Coverage) { c.Methods = []Method{MethodImport} },
		"no shared target": func(c *Coverage) { c.Targets = []TargetCoverage{{Address: "10.0.0.9"}} },
	} {
		b := coverage()
		spoil(&b)
		if a.CanCompare(b) {
			t.Errorf("%s: must not compare", name)
		}
	}
}

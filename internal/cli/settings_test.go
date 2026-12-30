package cli

import (
	"strings"
	"testing"
)

func TestNetworksHaveNames(t *testing.T) {
	r := newRig(t)
	r.run("scan", "--approval", r.approve("--target", "10.77.0.5", "--ports", "80"))
	var n struct{ Networks []struct{ ID, Name string } }
	r.json(&n, "network", "list")
	if len(n.Networks) != 1 || n.Networks[0].Name != "" {
		t.Fatalf("%+v", n)
	}
	if code, _, e := r.run("network", "name", n.Networks[0].ID[:6], "Head office"); code != ExitOK {
		t.Fatal(e)
	}
	if _, out, _ := r.run("device", "list", "--network", "head office"); !strings.Contains(out, "Head office") || !strings.Contains(out, "10.77.0.5") {
		t.Errorf("%s", out)
	}
	if code, _, e := r.run("device", "list", "--network", "elsewhere"); code == ExitOK || !strings.Contains(e, "network list") {
		t.Errorf("%d %s", code, e)
	}
	r.run("network", "name", "Head office", "")
	if r.json(&n, "network", "list"); n.Networks[0].Name != "" {
		t.Errorf("%+v", n)
	}
}

func TestSettingsCommand(t *testing.T) {
	r := newRig(t)
	if code, out, e := r.run("settings", "set", "attempts_per_second", "7"); code != ExitOK || !strings.Contains(out, "netra stop") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if code, _, e := r.run("settings", "set", "attempts_per_second", "700"); code == ExitOK || !strings.Contains(e, "from 1 to 50") {
		t.Errorf("%d %s", code, e)
	}
	if code, _, _ := r.run("settings", "reset", "attempts_per_second"); code != ExitOK {
		t.Error(code)
	}
}

func TestScheduleOutlivesNoApproval(t *testing.T) {
	r := newRig(t)
	id := r.approve("--target", "10.77.0.5", "--ports", "80")
	if code, _, e := r.run("schedule", "add", "--name", "Daily", "--approval", id, "--every", "24h"); code == ExitOK || !strings.Contains(e, "approval ends") {
		t.Errorf("a schedule that can never run: %d %s", code, e)
	}
	if code, out, e := r.run("schedule", "add", "--name", "Hourly", "--approval", id, "--every", "1h"); code != ExitOK || !strings.Contains(out, "APPROVED UNTIL") {
		t.Errorf("%d %s %s", code, out, e)
	}
}

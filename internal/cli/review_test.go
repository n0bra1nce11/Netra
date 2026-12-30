package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

func TestRestoreDuringScan(t *testing.T) {
	r := newRig(t)
	id := r.approve("--target", "10.77.0.0/26", "--ports", "80,81")
	b := filepath.Join(t.TempDir(), "b.db")
	r.run("storage", "backup", b)
	done := make(chan int, 1)
	go func() { c, _, _ := r.run("scan", "--approval", id); done <- c }()
	time.Sleep(400 * time.Millisecond)
	if c, _, e := r.run("storage", "restore", b, "--yes"); c == ExitOK || !strings.Contains(e, "in use") {
		t.Errorf("%d %s", c, e)
	}
	if c := <-done; c != ExitOK {
		t.Errorf("the scan ended with %d", c)
	}
	var runs model.Page[model.Run]
	if r.json(&runs, "run", "list"); runs.Total != 1 {
		t.Error("the scan's result is gone")
	}
}

func TestDeniedThroughBackgroundProcess(t *testing.T) {
	r := newRig(t)
	id := r.approve("--target", "10.77.0.5", "--ports", "80")
	r.background()
	if c, _, e := r.run("scope", "revoke", id); c != ExitOK {
		t.Fatal(e)
	}
	if c, _, e := r.run("scan", "--approval", id); c != ExitDenied {
		t.Errorf("%d %s", c, e)
	}
}

func TestNetworkFilter(t *testing.T) {
	r := newRig(t)
	r.serve("10.77.0.5:80", "x")
	id := r.approve("--target", "10.77.0.5", "--ports", "80")
	r.run("scan", "--approval", id)
	r.net.Close("10.77.0.5:80")
	r.run("scan", "--approval", id)
	var d model.Page[model.Device]
	r.json(&d, "device", "list")
	for _, k := range []string{"findings", "device list", "service list", "endpoint list", "changes", "run list"} {
		var p struct{ Total int }
		if code, out, _ := r.run(append(strings.Fields(k), "--network", "no-such-network")...); code == ExitOK || out != "" {
			t.Errorf("%s shows another network", k)
		}
		if r.json(&p, append(strings.Fields(k), "--network", d.Items[0].NetworkID[:8])...); p.Total == 0 {
			t.Errorf("%s: a shortened ID finds nothing", k)
		}
	}
	if c, _, _ := r.run("app", "list", "--network", "x"); c != ExitUsage {
		t.Error("applications belong to no network; the option would mislead")
	}
}

func TestInspectAndReview(t *testing.T) {
	r := newRig(t)
	r.serve("10.77.0.5:80", "Wiki")
	id := r.approve("--target", "10.77.0.5", "--ports", "80")
	var run model.Run
	r.json(&run, "scan", "--approval", id)
	var d model.Page[model.Device]
	var s model.Page[model.Service]
	var e model.Page[model.Endpoint]
	r.json(&d, "device", "list")
	r.json(&s, "service", "list")
	r.json(&e, "endpoint", "list")
	r.run("device", "label", d.Items[0].ID, "a", "--reviewed")
	r.run("device", "label", d.Items[0].ID, "b")
	if r.json(&d, "device", "list"); !d.Items[0].Reviewed || d.Items[0].Label != "b" {
		t.Errorf("a new label cleared the review: %+v", d.Items[0])
	}
	r.run("service", "review", s.Items[0].ID)
	r.run("service", "review", s.Items[0].ID, "--undo")
	if r.json(&s, "service", "list"); s.Items[0].Reviewed {
		t.Error("a review cannot be undone")
	}
	for _, x := range [][]string{{"device", "show", d.Items[0].ID}, {"service", "show", s.Items[0].ID}, {"endpoint", "show", e.Items[0].ID}, {"job", "list"}, {"baseline", run.ID}, {"baseline", "--clear", run.NetworkID}} {
		var v map[string]any
		r.json(&v, x...)
		if c, out, e := r.run(x...); c != ExitOK && x[0] != "baseline" || c == ExitOK && out == "" {
			t.Errorf("%v: %d %s", x, c, e)
		}
	}
	if c, _, _ := r.run("job", "cancel", "x"); c == ExitOK {
		t.Error("cancelled a job that does not exist")
	}
}

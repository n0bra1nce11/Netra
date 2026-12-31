package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/storage"
	"github.com/n0bra1nce11/Netra/internal/testnet"
)

type rig struct {
	t   *testing.T
	net *testnet.Net
	dir string
}

// newRig makes the commands use the fake network, whatever the state
// directory.
func newRig(t *testing.T) *rig {
	r := &rig{t, testnet.New(), filepath.Join(t.TempDir(), "state")}
	old := openApp
	openApp = func(ctx context.Context, dir string) (*app.App, error) {
		st, err := storage.Open(ctx, dir, storage.DefaultLimits())
		if err != nil {
			return nil, err
		}
		c := config.Default()
		c.Budget.AttemptsPerSecond, c.Budget.ConnectTimeout, c.Budget.ProbeTimeout = 50, 200*time.Millisecond, 200*time.Millisecond
		return app.New(app.Deps{Store: st, Net: r.net, Config: c, Dial: r.net.Dial, Dir: dir, Now: time.Now}), nil
	}
	t.Cleanup(func() { openApp = old })
	return r
}

func (r *rig) run(args ...string) (int, string, string) {
	r.t.Helper()
	return r.ctx(context.Background(), "", args...)
}

func (r *rig) ctx(ctx context.Context, in string, args ...string) (int, string, string) {
	r.t.Helper()
	var o, e bytes.Buffer
	code := Execute(ctx, append([]string{"--state-dir", r.dir}, args...), strings.NewReader(in), &o, &e)
	return code, o.String(), e.String()
}

func (r *rig) json(v any, args ...string) {
	r.t.Helper()
	code, out, errOut := r.run(append(args, "--json")...)
	if code != ExitOK {
		r.t.Fatalf("%v: code %d: %s", args, code, errOut)
	}
	d := json.NewDecoder(strings.NewReader(out))
	if err := d.Decode(v); err != nil {
		r.t.Fatalf("%v: not JSON: %v\n%s", args, err, out)
	}
	if _, err := d.Token(); err != io.EOF {
		r.t.Errorf("%v: more than one document on stdout", args)
	}
}

func (r *rig) serve(target, title string) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<title>"+title+"</title>") }))
	r.t.Cleanup(s.Close)
	r.net.Serve(target, s.Listener.Addr().String())
}

func (r *rig) approve(args ...string) string {
	r.t.Helper()
	var a model.Approval
	r.json(&a, append([]string{"scope", "approve", "--interface", "test0", "--authorized"}, args...)...)
	return a.ID
}

func TestCLIRequiresApproval(t *testing.T) {
	r := newRig(t)
	code, out, _ := r.run("scope", "preview", "--interface", "test0", "--target", "10.77.0.0/28", "--ports", "80,8000-8003")
	if code != ExitOK || !strings.Contains(out, "75 connection attempts") || !strings.Contains(out, "not a measurement") {
		t.Errorf("%d %s", code, out)
	}
	if code, _, e := r.run("scope", "approve", "--interface", "test0", "--target", "10.77.0.5"); code == ExitOK || !strings.Contains(e, "--authorized") {
		t.Errorf("approved without the statement: %d %s", code, e)
	}
	if code, _, _ := r.run("scan"); code != ExitUsage {
		t.Errorf("scan without an approval: %d", code)
	}
	if code, _, _ := r.run("scan", "--approval", "made-up"); code == ExitOK {
		t.Error("scan with an unknown approval")
	}
	id := r.approve("--target", "10.77.0.5", "--ports", "80")
	if code, _, e := r.run("scope", "revoke", id); code != ExitOK {
		t.Fatal(e)
	}
	if code, _, _ := r.run("scan", "--approval", id); code != ExitDenied {
		t.Errorf("scan with a revoked approval: %d", code)
	}
	if n := len(r.net.Dials()); n != 0 {
		t.Errorf("%d connections", n)
	}
}

func TestInteractiveApproval(t *testing.T) {
	r := newRig(t)
	args := []string{"scope", "approve", "--interface", "test0", "--target", "10.77.0.5", "--ports", "80", "--ask"}
	if code, _, _ := r.ctx(context.Background(), "y\n", args...); code == ExitOK {
		t.Error("approved with less than the full answer")
	}
	if code, out, e := r.ctx(context.Background(), "I am authorised\n", args...); code != ExitOK || !strings.Contains(out, "Approval") {
		t.Errorf("%d %s %s", code, out, e)
	}
}

func TestNoScopeWideningThroughCLI(t *testing.T) {
	r := newRig(t)
	for _, args := range [][]string{
		{"--target", "8.8.8.8"}, {"--target", "10.88.0.5"}, {"--target", "10.77.0.0/16"}, {"--target", "10.77.0.5", "--ports", "0"},
		{"--target", "10.77.0.5", "--ports", "1-65535"}, {"--target", "10.77.0.5", "--ports", "9-3"}, {"--target", "10.77.0.5", "--rate", "500"},
		{"--target", "10.77.0.5", "--methods", "udp"}, {"--target", "10.77.0.5", "--profile", "absent"}, {"--target", "10.77.0.5", "--host", "x=8.8.8.8"},
		{"--target", "10.77.0.5", "--host", "x"}, {},
	} {
		if code, _, _ := r.run(append([]string{"scope", "approve", "--interface", "test0", "--authorized"}, args...)...); code == ExitOK {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestCLIJSONPure(t *testing.T) {
	r := newRig(t)
	r.serve("10.77.0.5:18080", "Build \x1b[31mboard")
	id := r.approve("--target", "10.77.0.4/31", "--ports", "18080,18081", "--name", "lab")
	code, out, errOut := r.run("scan", "--approval", id, "--json")
	var run model.Run
	if err := json.Unmarshal([]byte(out), &run); code != ExitOK || err != nil || run.State != model.JobCompleted || run.SchemaVersion != 1 {
		t.Fatalf("%d %v %s", code, err, out)
	}
	if !strings.Contains(errOut, "4 of 4") {
		t.Errorf("progress belongs on stderr: %q", errOut)
	}
	var ends model.Page[model.Endpoint]
	r.json(&ends, "endpoint", "list")
	if ends.Total != 1 || ends.Items[0].Port != 18080 {
		t.Fatalf("%+v", ends)
	}
	for _, args := range [][]string{{"device", "list"}, {"service", "list"}, {"run", "list"}, {"run", "show", run.ID}, {"changes"}, {"findings"}, {"scope", "list"}, {"schedule", "list"},
		{"app", "list"}, {"app", "suggest"}, {"storage", "usage"}, {"doctor"}, {"profile", "list"}, {"status"}, {"adapter"}} {
		var v any
		r.json(&v, args...)
		if code, out, e := r.run(args...); code != ExitOK || strings.Contains(out, "\x1b") {
			t.Errorf("%v as text: %d %q %s", args, code, out, e)
		}
	}
	r.net.Close("10.77.0.5:18080")
	r.run("scan", "--approval", id)
	var ch model.Page[model.Change]
	r.json(&ch, "changes")
	if ch.Total != 1 || ch.Items[0].Kind != model.ChangeRefused {
		t.Errorf("%+v", ch.Items)
	}
	if code, _, e := r.run("ack", "change", ch.Items[0].ID); code != ExitOK {
		t.Error(e)
	}
	var runs model.Page[model.Run]
	r.json(&runs, "run", "list")
	var diff struct {
		Changes []model.Change `json:"changes"`
	}
	r.json(&diff, "compare", runs.Items[1].ID, runs.Items[0].ID)
	if len(diff.Changes) != 1 {
		t.Errorf("%+v", diff)
	}
	if code, _, e := r.run("baseline", run.ID); code != ExitOK {
		t.Error(e)
	}
	if code, _, _ := r.run("run", "delete", run.ID); code == ExitOK {
		t.Error("deleted without --yes")
	}
}

func TestCLIApplications(t *testing.T) {
	r := newRig(t)
	r.serve("10.77.0.5:80", "Wiki")
	r.run("scan", "--approval", r.approve("--target", "10.77.0.5", "--ports", "80"))
	var ends model.Page[model.Endpoint]
	r.json(&ends, "endpoint", "list")
	var a model.Application
	r.json(&a, "app", "add", "--name", "Wiki", "--owner", "me", "--tag", "docs")
	if code, _, e := r.run("app", "link", a.ID, ends.Items[0].ID, "--environment", "production"); code != ExitOK {
		t.Fatal(e)
	}
	r.json(&a, "app", "show", a.ID)
	if len(a.Links) != 1 || a.Links[0].Environment != "production" {
		t.Errorf("%+v", a)
	}
	if _, out, _ := r.run("app", "show", a.ID); !strings.Contains(out, ends.Items[0].URL) {
		t.Errorf("an ID alone says nothing: %s", out)
	}
	r.json(&a, "app", "edit", a.ID, "--owner", "you")
	if a.Name != "Wiki" || a.Owner != "you" || len(a.Tags) != 1 {
		t.Errorf("an edit changed other fields: %+v", a)
	}
	if code, _, e := r.run("app", "unlink", a.ID, ends.Items[0].ID); code != ExitOK {
		t.Error(e)
	}
	if code, _, e := r.run("app", "delete", a.ID, "--yes"); code != ExitOK {
		t.Error(e)
	}
	var d model.Page[model.Device]
	r.json(&d, "device", "list")
	if code, _, e := r.run("device", "label", d.Items[0].ID, "build server"); code != ExitOK {
		t.Error(e)
	}
	r.json(&d, "device", "list", "--search", "build server")
	if d.Total != 1 {
		t.Errorf("%+v", d)
	}
}

func TestScanInterrupted(t *testing.T) {
	r := newRig(t)
	id := r.approve("--target", "10.77.0.0/25", "--ports", "80,81")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(400*time.Millisecond, cancel)
	code, out, e := r.ctx(ctx, "", "scan", "--approval", id, "--json")
	var run model.Run
	if err := json.Unmarshal([]byte(out), &run); code != ExitPartial || err != nil || run.State != model.JobCancelled {
		t.Errorf("%d %v %s %s", code, err, out, e)
	}
}

func TestCLIStorage(t *testing.T) {
	r := newRig(t)
	r.run("status")
	b := filepath.Join(t.TempDir(), "b.db")
	if code, _, e := r.run("storage", "backup", b); code != ExitOK {
		t.Fatal(e)
	}
	if code, _, _ := r.run("storage", "restore", b); code == ExitOK {
		t.Error("restored without --yes")
	}
	if code, _, e := r.run("storage", "restore", b, "--yes"); code != ExitOK {
		t.Error(e)
	}
	if code, _, _ := r.run("storage", "prune", "--older-than", "10", "--yes"); code != ExitUsage {
		t.Errorf("a number without a unit: %d", code)
	}
	if code, _, e := r.run("storage", "prune", "--older-than", "90d", "--yes"); code != ExitOK {
		t.Error(e)
	}
	if code, _, e := r.run("import", "../adapter/testdata/scan.xml"); code != ExitOK {
		t.Error(e)
	}
	if code, _, _ := r.run("import", os.DevNull); code == ExitOK {
		t.Error("imported nothing")
	}
}

func TestCLISchedules(t *testing.T) {
	r := newRig(t)
	id := r.approve("--target", "10.77.0.5", "--ports", "80", "--valid-for", "7d")
	if code, _, _ := r.run("schedule", "add", "--name", "x", "--every", "5m", "--approval", id); code == ExitOK {
		t.Error("accepted 5 minutes")
	}
	var s model.Schedule
	r.json(&s, "schedule", "add", "--name", "hourly", "--every", "1h", "--approval", id)
	for _, args := range [][]string{{"schedule", "disable", s.ID}, {"schedule", "enable", s.ID, "--approval", id}, {"schedule", "history", s.ID}, {"schedule", "delete", s.ID, "--yes"}} {
		if code, _, e := r.run(args...); code != ExitOK {
			t.Errorf("%v: %s", args, e)
		}
	}
	if n := len(r.net.Dials()); n != 0 {
		t.Errorf("%d connections", n)
	}
}

// Everything the interface offers is available without it.
func TestAppAPIIndependentOfUI(t *testing.T) {
	r := newRig(t)
	code, out, _ := r.run("--help")
	if code != ExitOK {
		t.Fatal(code)
	}
	for _, c := range []string{"interfaces", "scope", "scan", "device", "service", "endpoint", "app", "run", "compare", "changes", "findings", "schedule", "import", "storage", "doctor", "status"} {
		if !strings.Contains(out, "\n  "+c+" ") {
			t.Errorf("no command %q", c)
		}
	}
}

func TestPlaces(t *testing.T) {
	r := newRig(t)
	r.serve("10.77.0.5:18080", "Build board")
	r.run("scan", "--approval", r.approve("--target", "10.77.0.5", "--ports", "18080", "--place", "Office"))
	if code, out, _ := r.run("place", "list"); code != ExitOK || !strings.Contains(out, "Office") || !strings.Contains(out, "10.77.0.0/24") {
		t.Errorf("%d %s", code, out)
	}
	if code, _, e := r.run("scope", "approve", "--interface", "test0", "--authorized", "--target", "10.77.0.5", "--place", "Home"); code == ExitOK || !strings.Contains(e, "belongs to another place") {
		t.Errorf("%d %s", code, e)
	}
	if code, _, e := r.run("place", "name", "office", "Head office"); code != ExitOK {
		t.Errorf("%s", e)
	}
	var runs model.Page[model.Run]
	if r.json(&runs, "run", "list", "--place", "head office"); runs.Total != 1 {
		t.Errorf("%+v", runs)
	}
	if code, _, e := r.run("run", "list", "--place", "nowhere"); code == ExitOK || !strings.Contains(e, "netra place list") {
		t.Errorf("%d %s", code, e)
	}
	if code, _, e := r.run("place", "move", "10.77", "Annex"); code == ExitOK {
		t.Errorf("moved a network that does not exist: %s", e)
	}
	if code, _, e := r.run("place", "move", runs.Items[0].NetworkID, "Annex"); code != ExitOK {
		t.Errorf("%s", e)
	}
	if code, _, _ := r.run("place", "remove", "Annex"); code == ExitOK {
		t.Error("removed a place with a scan")
	}
}

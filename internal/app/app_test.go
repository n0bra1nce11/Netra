package app_test

import (
	"context"
	"errors"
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
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/storage"
	"github.com/n0bra1nce11/Netra/internal/testnet"
)

type lab struct {
	*app.App
	net  *testnet.Net
	dir  string
	skew time.Duration
}

func newLab(t *testing.T) *lab { return labIn(t, filepath.Join(t.TempDir(), "state"), testnet.New()) }

func labIn(t *testing.T, dir string, n *testnet.Net) *lab {
	t.Helper()
	c := config.Default()
	c.Budget.AttemptsPerSecond, c.Budget.ConnectTimeout, c.Budget.ProbeTimeout = 50, 200*time.Millisecond, 300*time.Millisecond
	st, err := storage.Open(t.Context(), dir, storage.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{net: n, dir: dir}
	l.App = app.New(app.Deps{Store: st, Net: n, Config: c, Dial: n.Dial, Dir: dir, Now: func() time.Time { return time.Now().Add(l.skew) }})
	t.Cleanup(l.Close)
	return l
}

func (l *lab) page(t *testing.T, target, title string) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<title>"+title+"</title>") }))
	t.Cleanup(s.Close)
	l.net.Serve(target, s.Listener.Addr().String())
}

func (l *lab) approve(t *testing.T, targets []string, ports ...uint16) model.Approval {
	t.Helper()
	s := model.Scope{Name: "lab", Interface: "test0", Targets: targets}
	p := model.Profile{Name: "custom", Ports: ports, Methods: model.ActiveMethods}
	plan, err := l.Preview(t.Context(), s, p)
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.Approve(t.Context(), s, p, plan.Digest, model.Acknowledgement{Authorized: true, ValidFor: 2 * time.Hour}, model.PlaceChoice{})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestInventoryRealFixture(t *testing.T) {
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "Build board")
	a := l.approve(t, []string{"10.77.0.4/31"}, 18080, 18081)
	var last model.Job
	run, err := l.RunScan(t.Context(), a.ID, "", func(j model.Job) { last = j })
	if err != nil || run.State != model.JobCompleted || last.Attempted != 4 || last.Found != 1 {
		t.Fatalf("%+v %+v %v", run.State, last, err)
	}
	ends, _ := l.Endpoints(t.Context(), model.Query{})
	svcs, _ := l.Services(t.Context(), model.Query{})
	devs, _ := l.Devices(t.Context(), model.Query{})
	if ends.Total != 1 || ends.Items[0].Web.Title != "Build board" || svcs.Total != 1 || devs.Total != 2 {
		t.Errorf("%d endpoints, %d services, %d devices", ends.Total, svcs.Total, devs.Total)
	}
	if c, _ := l.Changes(t.Context(), model.Query{}); c.Total != 0 {
		t.Errorf("a first run has nothing to differ from: %+v", c.Items)
	}
	// Something new, and something gone quiet.
	l.page(t, "10.77.0.5:18081", "Dev server")
	l.net.Close("10.77.0.5:18080")
	if _, err := l.RunScan(t.Context(), a.ID, "", nil); err != nil {
		t.Fatal(err)
	}
	kinds := map[model.ChangeKind]int{}
	c, _ := l.Changes(t.Context(), model.Query{})
	for _, x := range c.Items {
		kinds[x.Kind]++
	}
	if kinds[model.ChangeNew] != 1 || kinds[model.ChangeRefused] != 1 || c.Total != 2 {
		t.Errorf("%+v", c.Items)
	}
	f, _ := l.Findings(t.Context(), model.Query{})
	found := false
	for _, x := range f.Items {
		found = found || x.Rule == "new-service"
	}
	if !found {
		t.Errorf("%+v", f.Items)
	}
	// Seen again, a finding is counted, not repeated; acknowledged, it stays so.
	id := ""
	for _, x := range f.Items {
		if x.Rule == "plaintext-http" && x.Port == 18081 {
			id = x.ID
		}
	}
	if err := l.Acknowledge(t.Context(), "finding", id); err != nil {
		t.Fatal(err)
	}
	if _, err := l.RunScan(t.Context(), a.ID, "", nil); err != nil {
		t.Fatal(err)
	}
	again, _ := l.Findings(t.Context(), model.Query{})
	for _, x := range again.Items {
		if x.ID == id && (!x.Acknowledged || x.Occurrences != 2) {
			t.Errorf("%+v", x)
		}
	}
	if again.Total != f.Total {
		t.Errorf("findings were repeated: %d, then %d", f.Total, again.Total)
	}
}

func TestApprovalIsRequired(t *testing.T) {
	l := newLab(t)
	s := model.Scope{Interface: "test0", Targets: []string{"10.77.0.5"}}
	p := model.Profile{Ports: []uint16{80}, Methods: model.ActiveMethods}
	plan, _ := l.Preview(t.Context(), s, p)
	if _, err := l.RunScan(t.Context(), plan.Digest, "", nil); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("%v", err)
	}
	if _, err := l.Approve(t.Context(), s, p, plan.Digest, model.Acknowledgement{}, model.PlaceChoice{}); err == nil {
		t.Error("approved without acknowledgement")
	}
	wider := s
	wider.Targets = []string{"10.77.0.0/24"}
	if _, err := l.Approve(t.Context(), wider, p, plan.Digest, model.Acknowledgement{Authorized: true}, model.PlaceChoice{}); err == nil {
		t.Error("approved a scope that was not the one previewed")
	}
	a := l.approve(t, []string{"10.77.0.5"}, 80)
	if err := l.Revoke(t.Context(), a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := l.RunScan(t.Context(), a.ID, "", nil); !errors.Is(err, policy.ErrDenied) {
		t.Errorf("%v", err)
	}
	if n := len(l.net.Dials()); n != 0 {
		t.Errorf("%d connections", n)
	}
	if r, _ := l.Runs(t.Context(), model.Query{}); r.Total != 0 {
		t.Errorf("a scan that never started left a run: %+v", r.Items)
	}
}

func TestScanCancelledPartial(t *testing.T) {
	l := newLab(t)
	a := l.approve(t, []string{"10.77.0.0/25"}, 80, 81)
	j, err := l.StartScan(t.Context(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if err := l.CancelJob(j.ID); err != nil {
		t.Fatal(err)
	}
	j, err = l.WaitJob(t.Context(), j.ID)
	if err != nil || j.State != model.JobCancelled || j.RunID == "" {
		t.Fatalf("%+v %v", j, err)
	}
	run, err := l.Run(t.Context(), j.RunID)
	if err != nil || run.State != model.JobCancelled || !run.Coverage.Truncated || run.Coverage.Attempted == 0 {
		t.Errorf("%v %+v", err, run.State)
	}
}

func TestRevokeStopsRunningScan(t *testing.T) {
	l := newLab(t)
	a := l.approve(t, []string{"10.77.0.0/25"}, 80, 81)
	j, _ := l.StartScan(t.Context(), a.ID)
	time.Sleep(200 * time.Millisecond)
	if err := l.Revoke(t.Context(), a.ID); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if j, _ = l.WaitJob(t.Context(), j.ID); j.State != model.JobCancelled || time.Since(start) > time.Second {
		t.Errorf("%+v after %s", j, time.Since(start))
	}
	n := len(l.net.Dials())
	time.Sleep(200 * time.Millisecond)
	if m := len(l.net.Dials()); m != n {
		t.Error("connections after revocation")
	}
}

func TestOneScannerPerStateDirectory(t *testing.T) {
	l := newLab(t)
	other := labIn(t, l.dir, l.net) // a second process on the same state
	a := l.approve(t, []string{"10.77.0.0/26"}, 80)
	j, err := l.StartScan(t.Context(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.RunScan(t.Context(), a.ID, "", nil); !errors.Is(err, app.ErrOwned) {
		t.Errorf("two processes scanned at once: %v", err)
	}
	l.CancelJob(j.ID)
	l.WaitJob(t.Context(), j.ID)
	small := other.approve(t, []string{"10.77.0.5"}, 80)
	if _, err := other.RunScan(t.Context(), small.ID, "", nil); err != nil {
		t.Errorf("the lock was not released: %v", err)
	}
}

func TestStartupNoImplicitMonitoring(t *testing.T) {
	l := newLab(t)
	a := l.approve(t, []string{"10.77.0.5"}, 80)
	s, err := l.SaveSchedule(t.Context(), model.Schedule{Name: "hourly", Interval: time.Hour}, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	n := testnet.New()
	l = labIn(t, l.dir, n)
	l.skew = 30 * time.Minute
	if st, _ := l.Status(t.Context()); st.Monitoring {
		t.Error("monitoring started by itself")
	}
	time.Sleep(100 * time.Millisecond)
	if len(n.Dials()) != 0 {
		t.Error("a saved schedule ran without being asked to")
	}
	got, _ := l.Schedules(t.Context(), "")
	if len(got) != 1 || got[0].ID != s.ID || got[0].State != model.ScheduleEnabled {
		t.Errorf("%+v", got)
	}
}

// Monitoring belongs to the process: it needs no session and no browser.
func TestMonitorRunsAndStops(t *testing.T) {
	l := newLab(t)
	a := l.approve(t, []string{"10.77.0.0/25"}, 80, 81)
	s, err := l.SaveSchedule(t.Context(), model.Schedule{Name: "q", Interval: 15 * time.Minute}, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	l.skew = 16 * time.Minute
	if err := l.StartMonitor(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := l.StartMonitor(t.Context()); err != nil { // starting twice is harmless
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if len(l.net.Dials()) == 0 {
		t.Fatal("the due schedule did not run")
	}
	other := labIn(t, l.dir, l.net)
	if err := other.StartMonitor(t.Context()); !errors.Is(err, app.ErrOwned) {
		t.Errorf("two processes monitor at once: %v", err)
	}
	l.StopMonitor()
	n := len(l.net.Dials())
	time.Sleep(200 * time.Millisecond)
	if len(l.net.Dials()) != n {
		t.Error("connections after monitoring stopped")
	}
	if x, _ := l.Schedule(t.Context(), s.ID); x.LastResult != "cancelled" || x.State != model.ScheduleEnabled {
		t.Errorf("%+v", x)
	}
	if err := other.StartMonitor(t.Context()); err != nil {
		t.Errorf("monitoring kept its lock: %v", err)
	}
}

func TestImportStaysSeparate(t *testing.T) {
	l := newLab(t)
	f, err := os.Open("../adapter/testdata/scan.xml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	run, err := l.Import(t.Context(), f, "")
	if err != nil || run.Source != model.SourceImport {
		t.Fatalf("%+v %v", run, err)
	}
	d, _ := l.Devices(t.Context(), model.Query{})
	if d.Total != 0 || len(l.net.Dials()) != 0 {
		t.Error("an import reached the live inventory or the network")
	}
	if err := l.SetBaseline(t.Context(), run.ID); err == nil {
		t.Error("an import became a baseline")
	}
}

func TestApplicationInputIsBounded(t *testing.T) {
	l := newLab(t)
	for _, a := range []model.Application{{}, {Name: " "}, {Name: strings.Repeat("x", 300)}, {Name: "a\x1b[31m"}, {Name: "a", Tags: make([]string, 100)}, {Name: "a", Description: strings.Repeat("x", 5000)}} {
		if _, err := l.SaveApplication(t.Context(), a); err == nil {
			t.Errorf("accepted %.60q", a.Name)
		}
	}
	a, err := l.SaveApplication(t.Context(), model.Application{Name: " Wiki ", Tags: []string{"b", "a", "b"}})
	if err != nil || a.ID == "" || a.Name != "Wiki" || len(a.Tags) != 2 || a.CreatedAt.IsZero() {
		t.Errorf("%+v %v", a, err)
	}
	if _, err := l.SaveApplication(t.Context(), model.Application{ID: "made-up", Name: "x"}); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("%v", err)
	}
}

func TestBaseline(t *testing.T) {
	l := newLab(t)
	a := l.approve(t, []string{"10.77.0.5"}, 18080)
	run, err := l.RunScan(t.Context(), a.ID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetBaseline(t.Context(), run.ID); err != nil {
		t.Fatal(err)
	}
	l.page(t, "10.77.0.5:18080", "X")
	for range 2 { // the second time it is no longer new, but still differs
		if _, err := l.RunScan(context.Background(), a.ID, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	f, _ := l.Findings(t.Context(), model.Query{Search: "baseline"})
	if f.Total != 1 || f.Items[0].Occurrences != 2 {
		t.Errorf("%+v", f.Items)
	}
}

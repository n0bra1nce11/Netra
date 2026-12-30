package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/model"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

// background runs "netra serve" in this process until the test ends.
func (r *rig) background(args ...string) (base string, exit chan int) {
	r.t.Helper()
	port := freePort(r.t)
	exit = make(chan int, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		c, _, e := r.ctx(ctx, "", append([]string{"serve", "--port", port}, args...)...)
		if c != ExitOK {
			r.t.Logf("serve: %d %s", c, e)
		}
		exit <- c
	}()
	r.t.Cleanup(func() {
		cancel()
		select {
		case c := <-exit:
			exit <- c
		case <-time.After(10 * time.Second):
			r.t.Error("serve did not end")
		}
	})
	for range 100 {
		if c, out, _ := r.run("status"); c == ExitOK && strings.Contains(out, "is running") {
			return "http://127.0.0.1:" + port, exit
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.t.Fatal("serve did not start")
	return "", nil
}

func (r *rig) status() (running bool, s app.Status) {
	r.t.Helper()
	var v struct {
		Running bool
		Status  app.Status
	}
	r.json(&v, "status")
	return v.Running, v.Status
}

func TestServeOpenStop(t *testing.T) {
	r := newRig(t)
	base, exit := r.background()
	if _, s := r.status(); s.Monitoring {
		t.Error("serve started monitoring by itself")
	}
	code, out, e := r.run("open", "--print")
	u, err := url.Parse(strings.TrimSpace(out))
	if code != ExitOK || err != nil || !strings.HasPrefix(out, base+"/#token=") || u.RawQuery != "" {
		t.Fatalf("%d %q %s", code, out, e)
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	q, _ := http.NewRequest("POST", base+"/api/v1/session", strings.NewReader(`{"token":"`+strings.TrimPrefix(u.Fragment, "token=")+`"}`))
	q.Header.Set("Origin", base)
	q.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(q)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if code, _, e := r.run("serve", "--port", freePort(t)); code == ExitOK || !strings.Contains(e, "already running") {
		t.Errorf("a second instance started: %d %s", code, e)
	}
	if code, _, e := r.run("stop"); code != ExitOK {
		t.Fatal(e)
	}
	select {
	case c := <-exit:
		exit <- c
		if c != ExitOK {
			t.Errorf("exit code %d", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not stop")
	}
	if running, _ := r.status(); running {
		t.Error("still running")
	}
	if code, out, _ := r.run("stop"); code != ExitOK || !strings.Contains(out, "not running") {
		t.Errorf("%d %s", code, out)
	}
}

// Other local users can read command lines, so the token never is on one: the
// browser is given a private file.
func TestOpenKeepsTokenOffCommandLines(t *testing.T) {
	r := newRig(t)
	base, _ := r.background()
	var opened []string
	old := openBrowser
	openBrowser = func(target string) error { opened = append(opened, target); return nil }
	defer func() { openBrowser = old }()
	if code, out, e := r.run("open"); code != ExitOK || strings.Contains(out+e, "token=") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if len(opened) != 1 || strings.Contains(opened[0], "token") || !strings.HasPrefix(opened[0], "file://"+r.dir) {
		t.Fatalf("%q", opened)
	}
	p := strings.TrimPrefix(opened[0], "file://")
	b, err := os.ReadFile(p)
	if err != nil || !regexp.MustCompile(regexp.QuoteMeta(base)+`/#token=[\w-]{43}`).Match(b) {
		t.Errorf("%v %s", err, b)
	}
	if i, _ := os.Stat(p); i.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", i.Mode().Perm())
	}
}

func TestStopCancelsAllJobs(t *testing.T) {
	r := newRig(t)
	id := r.approve("--target", "10.77.0.0/25", "--ports", "80,81")
	_, exit := r.background()
	type result struct {
		code int
		out  string
	}
	res := make(chan result, 1)
	go func() { c, out, _ := r.run("scan", "--approval", id, "--json"); res <- result{c, out} }()
	for i := 0; len(r.net.Dials()) < 5; i++ {
		if i > 200 {
			t.Fatal("the scan did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, s := r.status(); len(s.Jobs) != 1 || s.Jobs[0].State != model.JobRunning {
		t.Fatalf("the scan does not run in the background process: %+v", s.Jobs)
	}
	r.run("stop")
	exit <- <-exit
	n := len(r.net.Dials())
	time.Sleep(200 * time.Millisecond)
	if len(r.net.Dials()) != n {
		t.Error("connections after stop")
	}
	<-res
	var runs model.Page[model.Run]
	r.json(&runs, "run", "list")
	if runs.Total != 1 || runs.Items[0].State != model.JobCancelled {
		t.Errorf("the partial result was lost: %+v", runs.Items)
	}
}

func TestDelegatedScanCompletesAndCancels(t *testing.T) {
	r := newRig(t)
	id := r.approve("--target", "10.77.0.5", "--ports", "80")
	long := r.approve("--target", "10.77.0.0/25", "--ports", "80,81")
	r.background()
	var run model.Run
	r.json(&run, "scan", "--approval", id)
	if run.State != model.JobCompleted {
		t.Errorf("%+v", run.State)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(700*time.Millisecond, cancel)
	code, out, e := r.ctx(ctx, "", "scan", "--approval", long, "--json")
	if json.Unmarshal([]byte(out), &run); code != ExitPartial || run.State != model.JobCancelled {
		t.Errorf("%d %s %s", code, out, e)
	}
	if code, _, e := r.run("scan", "--approval", "absent"); code == ExitOK {
		t.Error(e)
	}
}

func TestMonitorCommands(t *testing.T) {
	r := newRig(t)
	started := 0
	old := startBackground
	startBackground = func(string, []string) error { started++; r.background(); return nil }
	defer func() { startBackground = old }()
	if c, out, _ := r.run("monitor", "status"); c != ExitOK || !strings.Contains(out, "off") {
		t.Errorf("%d %s", c, out)
	}
	if c, _, e := r.run("monitor", "start"); c != ExitOK {
		t.Fatal(e)
	}
	if _, s := r.status(); !s.Monitoring || started != 1 {
		t.Errorf("%+v, %d started", s, started)
	}
	if c, _, e := r.run("monitor", "start"); c != ExitOK || started != 1 {
		t.Errorf("%d %s, %d started", c, e, started)
	}
	if c, _, e := r.run("monitor", "stop"); c != ExitOK {
		t.Error(e)
	}
	if running, s := r.status(); !running || s.Monitoring {
		t.Errorf("stopping monitoring should leave Netra running: %v %+v", running, s)
	}
}

func TestServePortInUse(t *testing.T) {
	r := newRig(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	if code, _, e := r.run("serve", "--port", port); code != ExitError || !strings.Contains(e, port) {
		t.Errorf("%d %s", code, e)
	}
}

func TestNoOverwrite(t *testing.T) {
	r := newRig(t)
	id := r.approve("--target", "10.77.0.5", "--ports", "80", "--name", "Payroll")
	var run model.Run
	r.json(&run, "scan", "--approval", id)
	p := filepath.Join(t.TempDir(), "r.html")
	args := []string{"report", run.ID, "--format", "html", "--output", p}
	if c, _, e := r.run(args...); c != ExitOK {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(p)
	if i, _ := os.Stat(p); i.Mode().Perm() != 0o600 || strings.Contains(string(b), "10.77.0.5") || strings.Contains(string(b), "Payroll") {
		t.Errorf("mode %o, or the default report says too much", i.Mode().Perm())
	}
	if c, _, _ := r.run(args...); c == ExitOK {
		t.Error("overwrote a file")
	}
	if c, _, e := r.run(append(args, "--overwrite", "--addresses", "--names")...); c != ExitOK {
		t.Error(e)
	}
	b, _ = os.ReadFile(p)
	if i, _ := os.Stat(p); !strings.Contains(string(b), "10.77.0.5") || !strings.Contains(string(b), "Payroll") || i.Mode().Perm() != 0o600 {
		t.Error("the chosen details are missing")
	}
	link := filepath.Join(filepath.Dir(p), "link")
	os.Symlink(p, link)
	if c, _, _ := r.run("report", run.ID, "--format", "csv", "--output", link, "--overwrite"); c == ExitOK {
		if i, _ := os.Lstat(link); i.Mode()&os.ModeSymlink != 0 {
			t.Error("wrote through a link")
		}
		if now, _ := os.ReadFile(p); string(now) != string(b) {
			t.Error("changed the link's target")
		}
	}
	if c, out, _ := r.run("report", run.ID, "--format", "csv"); c != ExitOK || !strings.HasPrefix(out, "record,") {
		t.Errorf("%d %.40q", c, out)
	}
	if c, _, _ := r.run("report", run.ID, "--format", "pdf"); c != ExitUsage {
		t.Errorf("%d", c)
	}
	_ = io.Discard
}

// The menu entry has no terminal: a click must not end in silence.
func TestDesktopErrorsAreShown(t *testing.T) {
	r := newRig(t)
	var opened []string
	old, oldStart := openBrowser, startBackground
	openBrowser = func(target string) error { opened = append(opened, target); return nil }
	startBackground = func(string, []string) error { return errors.New("<b>port in use") }
	defer func() { openBrowser, startBackground = old, oldStart }()
	if code, _, _ := r.run("open", "--desktop"); code == ExitOK || len(opened) != 1 {
		t.Fatalf("%d %q", code, opened)
	}
	b, err := os.ReadFile(strings.TrimPrefix(opened[0], "file://"))
	if err != nil || !strings.Contains(string(b), "&lt;b&gt;port in use") {
		t.Errorf("%v %s", err, b)
	}
}

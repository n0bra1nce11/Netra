package lab

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMeasure times the built program on the lab's real network stack. It is
// a measurement, run by scripts/bench.sh, not a check.
func TestMeasure(t *testing.T) {
	bin := os.Getenv("NETRA_MEASURE")
	if bin == "" {
		t.Skip("a measurement: run scripts/bench.sh")
	}
	needLab(t)
	useNetwork(t)
	dir := filepath.Join(t.TempDir(), "state")
	run := func(args ...string) []byte {
		t.Helper()
		var out, msg bytes.Buffer
		c := exec.Command(bin, append([]string{"--state-dir", dir, "--json"}, args...)...)
		c.Stdout, c.Stderr = &out, &msg
		if err := c.Run(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, msg.String())
		}
		return out.Bytes()
	}
	approve := func(targets, ports string) string {
		t.Helper()
		var a struct{ ID string }
		if err := json.Unmarshal(run("scope", "approve", "--interface", "lab0", "--target", targets, "--ports", ports, "--authorized"), &a); err != nil || a.ID == "" {
			t.Fatal(err)
		}
		return a.ID
	}
	median := func(d []time.Duration) string {
		slices.Sort(d)
		return fmt.Sprintf("median %s, slowest %s of %d", d[len(d)/2].Round(100*time.Microsecond), d[len(d)-1].Round(100*time.Microsecond), len(d))
	}
	report := func(what, value string) { fmt.Printf("MEASURED | %s | %s |\n", what, value) }

	var starts []time.Duration
	for range 20 {
		s := time.Now()
		run("version")
		starts = append(starts, time.Since(s))
	}
	report("`netra version`, whole process", median(starts))

	// 14 addresses and 20 ports, of which 12 addresses stay silent.
	id := approve("10.77.0.0/28", "18070-18089")
	fixture(t, "/reset")
	s := time.Now()
	run("scan", "--approval", id)
	took, tr := time.Since(s), fixture(t, "/trace")
	report("scan of 14 addresses with 20 ports at the default limits", fmt.Sprintf("%.1f s, %d connection attempts on the wire, at most %d in any second", took.Seconds(), tr.Syns, tr.Peak))

	id = approve("10.77.0.0/28", "20000-20099")
	var stops []time.Duration
	for range 10 {
		c := exec.Command(bin, "--state-dir", dir, "scan", "--approval", id)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1200 * time.Millisecond)
		s := time.Now()
		c.Process.Signal(syscall.SIGINT)
		c.Wait()
		stops = append(stops, time.Since(s))
	}
	report("Ctrl-C to the end of the process, with silent connections open and the partial result saved", median(stops))

	s = time.Now()
	run("monitor", "start")
	report("`netra monitor start` until the background process answers", time.Since(s).Round(time.Millisecond).String())
	var st struct{ Status struct{ PID int } }
	if err := json.Unmarshal(run("status"), &st); err != nil {
		t.Fatal(err)
	}
	ticks := func() int {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", st.Status.PID))
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
		u, _ := strconv.Atoi(f[11])
		k, _ := strconv.Atoi(f[12])
		return u + k
	}
	time.Sleep(5 * time.Second) // the kernel still asks for the hosts of the last scan
	fixture(t, "/reset")
	before := ticks()
	time.Sleep(20 * time.Second)
	used := ticks() - before
	seen := fixture(t, "/trace").Seen
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", st.Status.PID))
	rss := ""
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, "VmRSS:"); ok {
			rss = strings.TrimSpace(v)
		}
	}
	report("background process, monitoring on and idle for 20 s", fmt.Sprintf("%s resident, %d ms of processor time, %d kinds of packets sent %v", rss, used*10, len(seen), seen))
	run("stop")
}

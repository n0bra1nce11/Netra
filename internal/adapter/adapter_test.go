package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

const secret = "SYNTHETICs3cr3tVALUE"

func load(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/scan.xml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func imp(s string) (model.Run, []model.Observation, error) {
	return Import(context.Background(), strings.NewReader(s), DefaultLimits())
}

func TestImportedProvenance(t *testing.T) {
	run, obs, err := imp(load(t))
	if err != nil {
		t.Fatal(err)
	}
	if run.Source != model.SourceImport || run.State != model.JobCompleted || run.ApprovalID != "" || !strings.HasPrefix(run.Coverage.ScopeDigest, "import:") {
		t.Errorf("%+v", run)
	}
	names := map[string]model.Observation{}
	for _, o := range obs {
		if err := model.ValidateObservation(o); err != nil {
			t.Error(err)
		}
		if o.Evidence.Source != model.SourceImport || o.Evidence.Method != model.MethodImport || !strings.Contains(o.Evidence.Vantage, "import") {
			t.Errorf("provenance: %+v", o.Evidence)
		}
		if o.Evidence.ObservedAt.Unix() != 1790000009 {
			t.Errorf("time %v is not the scan's own", o.Evidence.ObservedAt)
		}
		names[fmt.Sprintf("%s:%d", o.Address, o.Port)] = o
	}
	if len(obs) != 3 {
		t.Errorf("%d observations, want the host and two open ports", len(obs))
	}
	if h := names["10.20.0.4:80"].Service; h == nil || h.Product != "nginx" || h.Version != "1.25.3" || h.Confidence != model.ConfidenceObserved {
		t.Errorf("%+v", h)
	}
	if h := names["10.20.0.4:9999"].Service; h == nil || h.Confidence != model.ConfidenceInferred {
		t.Errorf("a table lookup is not an observation: %+v", h)
	}
	c := run.Coverage
	for port, want := range map[uint16]model.PortState{22: model.PortClosed, 80: model.PortOpen, 443: model.PortNoResponse, 53: model.PortUntested} {
		if got := c.State("10.20.0.4", port); got != want {
			t.Errorf("port %d: %s, want %s", port, got, want)
		}
	}
}

func TestOutOfScopeImportNotLive(t *testing.T) {
	run, obs, err := imp(load(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range obs {
		if o.Address != "10.20.0.4" {
			t.Errorf("kept %s", o.Address)
		}
	}
	if !strings.Contains(run.Coverage.Reason, "2") {
		t.Errorf("skipped addresses are not mentioned: %q", run.Coverage.Reason)
	}
	// Imported coverage never compares with a live run, or with anything.
	live := run.Coverage
	live.NetworkID, live.Interface = "n", "eth0"
	if run.Coverage.CanCompare(live) || live.CanCompare(run.Coverage) {
		t.Error("an import compares with a live run")
	}
}

func TestRedactBeforeStorage(t *testing.T) {
	s := strings.Replace(load(t), `product="nginx"`, `product="nginx password=`+secret+`"`, 1)
	run, obs, err := imp(s)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal([]any{run, obs})
	if strings.Contains(string(b), secret) {
		t.Errorf("secret kept: %s", b)
	}
}

func TestSyntheticSecretInError(t *testing.T) {
	for _, s := range []string{
		`<nmaprun start="` + secret + `">`, strings.Replace(load(t), `portid="80"`, `portid="`+secret+`"`, 1),
		strings.Replace(load(t), `addr="10.20.0.4"`, `addr="`+secret+`"`, 1), "<" + secret + ">", load(t)[:900] + "<" + secret,
	} {
		if _, _, err := imp(s); err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("error %v", err)
		}
	}
}

func TestOversizeMalformedAndDeepXML(t *testing.T) {
	good := load(t)
	for name, s := range map[string]string{
		"empty": "", "not xml": "hello", "wrong root": "<other/>", "truncated": good[:len(good)/2],
		"deep":            strings.Replace(good, "<runstats>", strings.Repeat("<a>", 1000)+strings.Repeat("</a>", 1000)+"<runstats>", 1),
		"entity":          strings.Replace(good, "<!DOCTYPE nmaprun>", `<!DOCTYPE nmaprun [<!ENTITY a "b">]>`, 1),
		"external entity": strings.Replace(good, "<!DOCTYPE nmaprun>", `<!DOCTYPE nmaprun SYSTEM "file:///etc/passwd">`, 1),
		"undefined":       strings.Replace(good, "nginx", "&x;", 1),
		"too many hosts":  strings.Replace(good, "<runstats>", strings.Repeat(`<host endtime="1790000009"><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/></host>`, 5000)+"<runstats>", 1),
		"second document": good + good,
		"encoding":        strings.Replace(good, "UTF-8", "UTF-7", 1),
	} {
		if _, _, err := imp(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	l := DefaultLimits()
	l.MaxBytes = 1000
	if _, _, err := Import(context.Background(), strings.NewReader(good), l); !errors.Is(err, ErrTooLarge) {
		t.Errorf("size limit: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Import(ctx, strings.NewReader(good), DefaultLimits()); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

func TestInvalidRecords(t *testing.T) {
	good := load(t)
	for name, r := range map[string][2]string{
		"port 0":       {`portid="80"`, `portid="0"`},
		"port range":   {`portid="80"`, `portid="65616"`},
		"state":        {`state="open" reason`, `state="ajar" reason`},
		"protocol":     {`protocol="tcp" portid="80"`, `protocol="ether" portid="80"`},
		"future":       {`endtime="1790000009"`, `endtime="99999999999"`},
		"address form": {`addr="10.20.0.4"`, `addr="10.20.0.004"`},
		"twice":        {`portid="80"`, `portid="22"`},
	} {
		if _, _, err := imp(strings.Replace(good, r[0], r[1], 1)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A scan that did not finish is partial.
	run, _, err := imp(strings.Replace(good, `exit="success"`, `exit="error"`, 1))
	if err != nil || run.State != model.JobPartial || !run.Coverage.Truncated {
		t.Errorf("%v %+v", err, run.State)
	}
}

func TestMissingToolImportOnly(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	c := Detect()
	if c.Installed || c.Active || !c.Import || c.Reason == "" {
		t.Errorf("%+v", c)
	}
}

// The tool is found but never run: a program that would leave a mark if it
// were started stands in for it.
func TestUnverifiedAdapterDisabled(t *testing.T) {
	dir := t.TempDir()
	mark := filepath.Join(dir, "ran")
	if err := os.WriteFile(filepath.Join(dir, "nmap"), []byte("#!/bin/sh\ntouch "+mark+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	c := Detect()
	if !c.Installed || c.Active || !c.Import || !strings.Contains(c.Reason, "each connection") {
		t.Errorf("%+v", c)
	}
	n := 0
	cov, err := Run(context.Background(), model.Approval{}, func(model.Observation) error { n++; return nil })
	if !errors.Is(err, ErrActiveUnavailable) || n != 0 || cov.Attempted != 0 {
		t.Errorf("%v %d %+v", err, n, cov)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(mark); err == nil {
		t.Error("the external tool was started")
	}
}

func FuzzImport(f *testing.F) {
	b, _ := os.ReadFile("testdata/scan.xml")
	f.Add(string(b))
	f.Add(`<nmaprun start="1790000000"><host><address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>`)
	f.Fuzz(func(t *testing.T, s string) {
		run, obs, err := imp(s)
		if err != nil {
			return
		}
		if run.Coverage.NetworkID != "" {
			t.Fatal("an import claims a live network")
		}
		for _, o := range obs {
			if err := model.ValidateObservation(o); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestImportSummarisedPortsAndMissingTime(t *testing.T) {
	const doc = `<?xml version="1.0"?><nmaprun><host endtime="1700000000"><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports><extraports state="closed" count="999"/><port protocol="tcp" portid="80"><state state="open"/></port></ports></host><runstats><finished time="1700000001" exit="success"/></runstats></nmaprun>`
	run, _, err := Import(t.Context(), strings.NewReader(doc), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if run.Coverage.Attempted != 1000 || run.Coverage.Planned != 1000 || !strings.Contains(run.Coverage.Reason, "999") {
		t.Errorf("%+v", run.Coverage)
	}
	if run.StartedAt.Year() != 2023 {
		t.Errorf("started in %d", run.StartedAt.Year())
	}
	if _, _, err := Import(t.Context(), strings.NewReader(strings.Replace(doc, "999", "99999999", 1)), DefaultLimits()); err == nil {
		t.Error("accepted more ports than there are")
	}
}

func TestImportedTimesAndEncryption(t *testing.T) {
	doc := func(start, end, service string) string {
		return `<?xml version="1.0"?><nmaprun start="` + start + `"><host endtime="1790000009"><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/>` + service + `</port></ports></host><runstats><finished time="` + end + `" exit="success"/></runstats></nmaprun>`
	}
	_, obs, err := imp(doc("1790000000", "1790000010", `<service name="http" tunnel="ssl" method="probed"/>`))
	if err != nil || len(obs) == 0 || obs[0].Service == nil || obs[0].Service.Name != "https" {
		t.Errorf("%v %+v", err, obs)
	}
	for _, x := range [][2]string{{"1", "1790000010"}, {"1790000000", "253402300799"}} {
		if _, _, err := imp(doc(x[0], x[1], "")); err == nil || !strings.Contains(err.Error(), "plausible") {
			t.Errorf("%v: %v", x, err)
		}
	}
}

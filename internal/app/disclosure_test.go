package app_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/protocol"
	"github.com/n0bra1nce11/Netra/internal/report"
	"github.com/n0bra1nce11/Netra/internal/testnet"
)

// Reports built from real scans of pages that name themselves, their owner and
// other hosts wherever a server can. Nothing of that may get out.
func TestDefaultReportOfRealScansNamesNothing(t *testing.T) {
	l := newLab(t)
	serve := func(target string, h http.HandlerFunc) {
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		l.net.Serve(target, s.Listener.Addr().String())
	}
	serve("10.77.0.57:18080", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3 (nas01.corp.example)")
		w.Header().Set("X-Powered-By", "fd00:12::34 zeus")
		io.WriteString(w, `<title>Board minutes</title><meta name="generator" content="Minutes of zeus">`)
	})
	serve("10.77.0.20:18080", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<title>Board minutes</title>") })
	a := l.approve(t, []string{"10.77.0.0/26"}, 18080)
	base := l.scan(t, a)
	if err := l.SetBaseline(t.Context(), base.ID); err != nil {
		t.Fatal(err)
	}
	serve("10.77.0.57:18080", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://hr-payroll.corp.example/login")
		w.WriteHeader(302)
		io.WriteString(w, "<title>Contoso acquisition</title>")
	})
	l.scan(t, a)
	last := l.scan(t, a)

	ids := []string{base.ID, last.ID}
	secretNames := regexp.MustCompile(`(?i)board|minutes|contoso|zeus`)
	secretHosts := regexp.MustCompile(`(?i)10\.77|corp\.example|hr-payroll|nas01|fd00:|test0`)
	digest := regexp.MustCompile(`"[0-9a-f]{24}"`)
	full, err := l.BuildReport(t.Context(), ids, report.Disclosure{Addresses: true, Names: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []report.Format{report.JSON, report.CSV, report.HTML} {
		out := func(r model.Report) string {
			var b bytes.Buffer
			if err := report.Render(t.Context(), &b, f, r); err != nil {
				t.Fatal(err)
			}
			return b.String()
		}
		if s := out(full); !secretNames.MatchString(s) || !strings.Contains(s, "hr-payroll") {
			t.Fatalf("%s: the scans do not hold what this test looks for", f)
		}
		for _, d := range []report.Disclosure{{}, {Addresses: true}, {Names: true}} {
			r, err := l.BuildReport(t.Context(), ids, d)
			if err != nil {
				t.Fatal(err)
			}
			s := out(r)
			if m := secretNames.FindString(s); !d.Names && m != "" {
				t.Errorf("%s %+v: names %q", f, d, m)
			}
			if m := secretHosts.FindString(s); !d.Addresses && m != "" {
				t.Errorf("%s %+v: host %q", f, d, m)
			}
			if m := digest.FindString(s); !d.Addresses && m != "" {
				t.Errorf("%s %+v: digest %s", f, d, m)
			}
		}
	}

	// Neither numbers, order nor times say which address is which: with 62
	// addresses, 57 stays at its place by chance once in 62 reports.
	same, orders := 0, map[string]bool{} // what 10.77.0.57 is called
	for range 12 {
		r, err := l.BuildReport(t.Context(), ids, report.Disclosure{})
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range r.Observations {
			if o.Web != nil && o.Web.Status == 302 {
				orders[o.Address] = true
				if o.Address == "host-57" {
					same++
				}
			}
			run := r.Runs[0]
			if o.RunID == r.Runs[1].ID {
				run = r.Runs[1]
			}
			if !o.Evidence.ObservedAt.Equal(run.FinishedAt) {
				t.Fatal("the time of an observation shows its place in the scan")
			}
		}
		for i := 1; i < len(r.Runs[1].Coverage.Targets); i++ {
			if len(r.Runs[1].Coverage.Targets[i].Address) < len(r.Runs[1].Coverage.Targets[i-1].Address) {
				t.Fatal("rows are not in the order of the made-up names")
			}
		}
	}
	if same > 3 || len(orders) < 6 {
		t.Errorf("the made-up names follow the addresses: %d, %v", same, orders)
	}
}

// Every name Netra gives a service itself has to stay in reports.
func TestReportsKeepNetrasServiceNames(t *testing.T) {
	var r model.Report
	want := map[uint16]string{}
	for p := uint16(1); p < 65535; p++ {
		if h := protocol.InferFromPort(p); h.Name != "" {
			want[p] = h.Name
			r.Observations = append(r.Observations, model.ReportedFact{Observation: model.Observation{ID: h.Name, Kind: model.KindService, Port: p, Service: &h}})
		}
	}
	for _, o := range report.Minimize(r, report.Disclosure{}).Observations {
		if o.Service.Name != want[o.Port] {
			t.Errorf("port %d: %q instead of %q", o.Port, o.Service.Name, want[o.Port])
		}
	}
	if len(want) < 40 {
		t.Error("nothing was compared")
	}
}

// The finding about an incomplete run repeats the reason, which names the
// interface.
func TestInterruptedScanHidesTheInterface(t *testing.T) {
	const name = "enx020000000002"
	l := newLab(t)
	l.net.Update(func(n *testnet.Net) { n.Iface.Name = name })
	s := model.Scope{Interface: name, Targets: []string{"10.77.0.0/26"}}
	p := model.Profile{Name: "Contoso audit", Ports: []uint16{80}, Methods: model.ActiveMethods}
	plan, err := l.Preview(t.Context(), s, p)
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.Approve(t.Context(), s, p, plan.Digest, model.Acknowledgement{Authorized: true}, model.PlaceChoice{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	l.net.OnDial = func(netip.AddrPort) {
		if n++; n == 20 {
			l.net.Update(func(x *testnet.Net) {
				x.Iface.Up, x.Iface.Scannable, x.Iface.Reason = false, false, "the interface is down or not connected"
			})
		}
	}
	run, _ := l.RunScan(t.Context(), a.ID, "", nil)
	if !strings.Contains(run.Coverage.Reason, name) {
		t.Fatalf("the reason does not name the interface: %q", run.Coverage.Reason)
	}
	for _, d := range []report.Disclosure{{}, {Names: true}} {
		r, err := l.BuildReport(t.Context(), []string{run.ID}, d)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []report.Format{report.JSON, report.CSV, report.HTML} {
			var b bytes.Buffer
			if err := report.Render(t.Context(), &b, f, r); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(b.String(), name) || !strings.Contains(b.String(), "interface-1") {
				t.Errorf("%s %+v: the interface is shown, or the reason is gone", f, d)
			}
			if !d.Names && strings.Contains(b.String(), "Contoso") {
				t.Errorf("%s: the name of the profile is shown", f)
			}
		}
	}
}

// Many networks use the same addresses. A report about one must not name the
// applications of another.
func TestReportLeavesOutOtherNetworks(t *testing.T) {
	l := newLab(t)
	s := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(s.Close)
	l.net.Serve("10.77.0.5:18080", s.Listener.Addr().String())
	first := l.scan(t, l.approve(t, []string{"10.77.0.5"}, 18080))
	ends, err := l.Endpoints(t.Context(), model.Query{NetworkID: first.NetworkID})
	if err != nil || len(ends.Items) == 0 {
		t.Fatal(err, ends)
	}
	x, err := l.SaveApplication(t.Context(), model.Application{Name: "Payroll of A"})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Link(t.Context(), x.ID, ends.Items[0].ID, "production"); err != nil {
		t.Fatal(err)
	}
	l.net.Update(func(n *testnet.Net) { n.GateMAC = "02:00:00:00:99:99" })
	second := l.scan(t, l.approve(t, []string{"10.77.0.5"}, 18080))
	if first.NetworkID == second.NetworkID {
		t.Fatal("the networks are the same")
	}
	for id, want := range map[string]int{first.ID: 1, second.ID: 0} {
		r, err := l.BuildReport(t.Context(), []string{id}, report.Disclosure{Addresses: true, Names: true})
		if err != nil || len(r.Applications) != want {
			t.Errorf("%v: %d applications instead of %d", err, len(r.Applications), want)
		}
	}
}

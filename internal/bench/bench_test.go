// Package bench measures Netra on synthetic data. The numbers in
// docs/BENCHMARKS.md come from scripts/bench.sh, which runs these.
package bench

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/adapter"
	"github.com/n0bra1nce11/Netra/internal/compare"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/protocol"
	"github.com/n0bra1nce11/Netra/internal/registry"
	"github.com/n0bra1nce11/Netra/internal/report"
	"github.com/n0bra1nce11/Netra/internal/rules"
	"github.com/n0bra1nce11/Netra/internal/storage"
	"github.com/n0bra1nce11/Netra/internal/testnet"
)

// The data set: a full /24 where every device has 8 open ports, 2 of them web
// pages. That is 2032 services and 508 endpoints, more than most scans find.
const (
	devices = 254
	open    = 8
	web     = 2
)

var began = time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)

// scan returns run k and what it saw. Every tenth device has one more port
// open in odd runs, so that two runs differ.
func scan(k int) (model.Run, []model.Observation) {
	at := began.Add(time.Duration(k) * time.Hour)
	ports := []uint16{}
	for p := range uint16(30) {
		ports = append(ports, 8000+p)
	}
	cov := model.Coverage{ScopeDigest: "bench", NetworkID: "bench", Interface: "test0", Vantage: "10.77.0.2 via test0", Methods: model.ActiveMethods, Ports: ports,
		Planned: devices * len(ports), Attempted: devices * len(ports)}
	var obs []model.Observation
	add := func(o model.Observation, m model.Method) {
		o.ID = fmt.Sprintf("r%d-%d", k, len(obs))
		o.Evidence = model.Evidence{Method: m, Source: model.SourceNative, ObservedAt: at, ScopeDigest: "bench", Vantage: cov.Vantage, Confidence: model.ConfidenceObserved}
		obs = append(obs, o)
	}
	for d := range devices {
		addr := fmt.Sprintf("10.77.0.%d", d+1)
		n := open
		if d%10 == 0 && k%2 == 1 {
			n++
		}
		cov.Targets = append(cov.Targets, model.TargetCoverage{Address: addr, Host: model.HostReachable, Open: ports[:n], Closed: ports[n:]})
		add(model.Observation{Kind: model.KindHost, Address: addr, Host: model.HostReachable, MAC: fmt.Sprintf("02:00:00:00:01:%02x", d)}, model.MethodTCPConnect)
		for i, p := range ports[:n] {
			o := model.Observation{Kind: model.KindService, Address: addr, Port: p, Protocol: "tcp", State: model.PortOpen, Service: &model.ServiceHint{Name: "ssh", Product: "OpenSSH", Version: "9.6", Confidence: model.ConfidenceObserved, Basis: "greeting"}}
			if i < web {
				o.Service = &model.ServiceHint{Name: "http", Confidence: model.ConfidenceObserved, Basis: "HTTP response"}
			}
			add(o, model.MethodTCPConnect)
			if i < web {
				add(model.Observation{Kind: model.KindWeb, Address: addr, Port: p, Protocol: "tcp", State: model.PortOpen,
					Web: &model.WebEvidence{Scheme: "http", Status: 200, Title: fmt.Sprintf("Service %d on %d", i, d), Headers: map[string]string{"server": "nginx/1.25.3"}, Technologies: []string{"nginx"}}}, model.MethodHTTP)
			}
		}
	}
	return model.Run{ID: fmt.Sprintf("run%05d", k), Source: model.SourceNative, State: model.JobCompleted, StartedAt: at, FinishedAt: at.Add(time.Minute), NetworkID: "bench",
		Network: model.NetworkIdentity{Interface: "test0", Prefix: "10.77.0.0/24", Gateway: "10.77.0.1"}, ScopeName: "bench", Profile: "standard", Coverage: cov, Observations: len(obs)}, obs
}

func seed(b testing.TB, dir string, runs int) *storage.Store {
	b.Helper()
	s, err := storage.Open(b.Context(), dir, storage.DefaultLimits())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	var inv registry.Inventory
	for k := range runs {
		save(b, s, &inv, k)
	}
	return s
}

func save(b testing.TB, s *storage.Store, inv *registry.Inventory, k int) {
	b.Helper()
	r, obs := scan(k)
	*inv = registry.Apply(*inv, r, obs)
	in := storage.Scan{Run: r, Observations: obs, Coverage: r.Coverage, Devices: inv.Devices, Services: inv.Services, Endpoints: inv.Endpoints}
	if k > 0 {
		pr, po := scan(k - 1)
		var err error
		if in.Changes, err = compare.Compare(pr, r, po, obs); err != nil {
			b.Fatal(err)
		}
	}
	in.Findings = rules.Evaluate(b.Context(), rules.Input{Run: r, Observations: obs, Changes: in.Changes})
	if err := s.SaveScan(b.Context(), in); err != nil {
		b.Fatal(err)
	}
}

// TestDataSet keeps the data valid, or the numbers would mean nothing. With
// NETRA_SEED it also writes the data set there, for the dashboard.
func TestDataSet(t *testing.T) {
	dir, runs := filepath.Join(t.TempDir(), "state"), 2
	if d := os.Getenv("NETRA_SEED"); d != "" {
		dir, runs = d, 20
	}
	s := seed(t, dir, runs)
	d, _ := s.Devices(t.Context(), model.Query{})
	v, _ := s.Services(t.Context(), model.Query{})
	e, _ := s.Endpoints(t.Context(), model.Query{})
	c, _ := s.Changes(t.Context(), model.Query{RunID: "run00001"})
	if d.Total != devices || v.Total != devices*open+26 || e.Total != devices*web || c.Total != 26 {
		t.Errorf("%d devices, %d services, %d endpoints, %d changes", d.Total, v.Total, e.Total, c.Total)
	}
	_, obs := scan(1)
	for _, o := range obs {
		if err := model.ValidateObservation(o); err != nil {
			t.Fatal(err)
		}
	}
}

func BenchmarkPreview(b *testing.B) { // 254 addresses and 30 ports
	p := policy.New(testnet.New(), config.Default(), time.Now)
	ports := make([]uint16, 30)
	for i := range ports {
		ports[i] = uint16(8000 + i)
	}
	for b.Loop() {
		if _, err := p.Preview(b.Context(), model.Scope{Interface: "test0", Targets: []string{"10.77.0.0/24"}}, model.Profile{Ports: ports, Methods: model.ActiveMethods}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheck(b *testing.B) { // before every connection, twice
	n := testnet.New()
	p := policy.New(n, config.Default(), time.Now)
	plan, err := p.Preview(b.Context(), model.Scope{Interface: "test0", Targets: []string{"10.77.0.0/24"}}, model.Profile{Ports: []uint16{80}, Methods: model.ActiveMethods})
	if err != nil {
		b.Fatal(err)
	}
	a, err := p.Authorize(plan, model.Acknowledgement{Authorized: true})
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if err := p.Check(b.Context(), a, netip.MustParseAddrPort("10.77.0.200:80")); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkClassifyGreeting(b *testing.B) {
	g := []byte("220 mail.example.test ESMTP Postfix (Debian/GNU)\r\n")
	for b.Loop() {
		protocol.ClassifyGreeting(g)
	}
}

func BenchmarkImport(b *testing.B) { // 254 hosts with 30 ports each
	var s strings.Builder
	s.WriteString(`<nmaprun start="1790000000">`)
	for d := range devices {
		fmt.Fprintf(&s, `<host><status state="up"/><address addr="10.77.0.%d" addrtype="ipv4"/><ports>`, d+1)
		for p := range 30 {
			fmt.Fprintf(&s, `<port protocol="tcp" portid="%d"><state state="open"/><service name="http" product="nginx" method="probed"/></port>`, 8000+p)
		}
		s.WriteString(`</ports></host>`)
	}
	s.WriteString(`<runstats><finished time="1790000100" exit="success"/></runstats></nmaprun>`)
	b.SetBytes(int64(s.Len()))
	for b.Loop() {
		if _, _, err := adapter.Import(b.Context(), strings.NewReader(s.String()), adapter.DefaultLimits()); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompare(b *testing.B) {
	r0, o0 := scan(0)
	r1, o1 := scan(1)
	for b.Loop() {
		if c, err := compare.Compare(r0, r1, o0, o1); err != nil || len(c) == 0 {
			b.Fatal(err)
		}
	}
}

func BenchmarkSaveScan(b *testing.B) { // inventory, comparison, findings and one transaction
	s := seed(b, filepath.Join(b.TempDir(), "state"), 0)
	var inv registry.Inventory
	k := 0
	for b.Loop() {
		save(b, s, &inv, k)
		k++
	}
}

func BenchmarkQuery(b *testing.B) {
	s := seed(b, filepath.Join(b.TempDir(), "state"), 5)
	for name, f := range map[string]func(context.Context) error{
		"devices": func(c context.Context) error { _, err := s.Devices(c, model.Query{Limit: 50}); return err },
		"services-search": func(c context.Context) error {
			_, err := s.Services(c, model.Query{Search: "10.77.0.99:", Limit: 50})
			return err
		},
		"findings": func(c context.Context) error { _, err := s.Findings(c, model.Query{Limit: 50}); return err },
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if err := f(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkReport(b *testing.B) {
	r, obs := scan(1)
	var facts []model.ReportedFact
	for _, o := range obs {
		facts = append(facts, model.ReportedFact{RunID: r.ID, Observation: o})
	}
	in := model.Report{Runs: []model.Run{r}, Observations: facts, Findings: rules.Evaluate(b.Context(), rules.Input{Run: r, Observations: obs})}
	for _, f := range []report.Format{report.JSON, report.CSV, report.HTML} {
		b.Run(string(f), func(b *testing.B) {
			for b.Loop() {
				if err := report.Render(b.Context(), io.Discard, f, report.Minimize(in, report.Disclosure{})); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

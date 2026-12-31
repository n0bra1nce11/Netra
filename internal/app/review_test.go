package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/report"
	"github.com/n0bra1nce11/Netra/internal/rules"
	"github.com/n0bra1nce11/Netra/internal/storage"
	"github.com/n0bra1nce11/Netra/internal/testnet"
)

func (l *lab) approveWith(t *testing.T, name string, methods []model.Method, hosts []string, targets []string, ports ...uint16) model.Approval {
	t.Helper()
	s := model.Scope{Name: name, Interface: "test0", Targets: targets}
	for _, h := range hosts {
		s.Hostnames = append(s.Hostnames, model.HostMapping{Name: h, Address: netip.MustParseAddr(targets[0])})
	}
	p := model.Profile{Name: "custom", Ports: ports, Methods: methods}
	plan, err := l.Preview(t.Context(), s, p)
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.Approve(t.Context(), s, p, plan.Digest, model.Acknowledgement{Authorized: true, ValidFor: time.Hour}, model.PlaceChoice{})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (l *lab) scan(t *testing.T, a model.Approval) model.Run {
	t.Helper()
	r, err := l.RunScan(t.Context(), a.ID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (l *lab) changes(t *testing.T, run string) string {
	t.Helper()
	c, err := l.Changes(t.Context(), model.Query{RunID: run, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range c.Items {
		out = append(out, string(x.Kind)+" "+x.Subject+" "+x.Address)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func (l *lab) finding(t *testing.T, search string) model.Finding {
	t.Helper()
	f, err := l.Findings(t.Context(), model.Query{Search: search})
	if err != nil || f.Total != 1 {
		t.Fatalf("%d findings for %q: %v", f.Total, search, err)
	}
	return f.Items[0]
}

func TestRevokeFromAnotherProcess(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	b := labIn(t, l.dir, l.net)
	a := l.approve(t, []string{"10.77.0.0/25"}, 80, 81)
	done := make(chan model.Run, 1)
	go func() { r, _ := l.RunScan(context.Background(), a.ID, "", nil); done <- r }()
	time.Sleep(400 * time.Millisecond)
	if err := b.Revoke(t.Context(), a.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // what was past its check already
	n := len(l.net.Dials())
	if r := <-done; r.State == model.JobCompleted || len(l.net.Dials()) != n {
		t.Errorf("%d connections after the revocation, run %s", len(l.net.Dials())-n, r.State)
	}
}

type hooked struct {
	*testnet.Net
	mu   sync.Mutex
	hook func()
}

func (s *hooked) Interfaces(c context.Context) ([]model.Interface, error) {
	s.mu.Lock()
	h := s.hook
	s.hook = nil
	s.mu.Unlock()
	if h != nil {
		h()
	}
	return s.Net.Interfaces(c)
}

func TestRevokeWhileStarting(t *testing.T) {
	t.Parallel()
	n := &hooked{Net: testnet.New()}
	dir := filepath.Join(t.TempDir(), "state")
	st, err := storage.Open(t.Context(), dir, storage.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	x := app.New(app.Deps{Store: st, Net: n, Config: config.Default(), Dial: n.Dial, Dir: dir, Now: time.Now})
	defer x.Close()
	a := (&lab{App: x, net: n.Net, dir: dir}).approve(t, []string{"10.77.0.0/28"}, 80)
	n.hook = func() { // the approval has been read by now
		if err := x.Revoke(context.Background(), a.ID); err != nil {
			t.Error(err)
		}
	}
	if j, err := x.StartScan(t.Context(), a.ID); err == nil {
		x.WaitJob(t.Context(), j.ID)
	}
	if c := len(n.Dials()); c != 0 {
		t.Errorf("%d connections under a revoked approval", c)
	}
}

func TestChangesSurviveOtherRuns(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "A")
	a := l.approveWith(t, "", model.ActiveMethods, nil, []string{"10.77.0.5"}, 18080, 18081)
	b := l.approveWith(t, "", model.ActiveMethods, nil, []string{"10.77.0.6"}, 18080, 18081)
	first := l.scan(t, a)
	l.scan(t, b)
	l.net.Close("10.77.0.5:18080")
	l.page(t, "10.77.0.5:18081", "NEW")
	r := l.scan(t, a)
	if c := l.changes(t, r.ID); c != "new service 10.77.0.5, refused service 10.77.0.5" {
		t.Errorf("%q", c)
	}
	c, _ := l.Changes(t.Context(), model.Query{RunID: r.ID})
	for _, x := range c.Items {
		if x.BeforeRunID != first.ID {
			t.Errorf("the change names run %s, the evidence is in %s", x.BeforeRunID, first.ID)
		}
	}
}

func TestChangesSurviveCancelledRun(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.page(t, "10.77.0.100:18081", "A")
	a := l.approve(t, []string{"10.77.0.64/26"}, 18080, 18081)
	l.scan(t, a)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(300*time.Millisecond, cancel)
	if r, _ := l.RunScan(ctx, a.ID, "", nil); r.State != model.JobCancelled {
		t.Fatal(r.State)
	}
	l.net.Close("10.77.0.100:18081")
	l.page(t, "10.77.0.101:18081", "NEW")
	if c := l.changes(t, l.scan(t, a).ID); c != "new service 10.77.0.101, refused service 10.77.0.100" {
		t.Errorf("%q", c)
	}
}

func TestAcknowledgementIsForTheEvidence(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "One")
	a := l.approve(t, []string{"10.77.0.5"}, 18080)
	if err := l.SetBaseline(t.Context(), l.scan(t, a).ID); err != nil {
		t.Fatal(err)
	}
	l.page(t, "10.77.0.5:18080", "Two")
	l.scan(t, a)
	l.Acknowledge(t.Context(), "finding", l.finding(t, "baseline").ID)
	l.scan(t, a)
	if !l.finding(t, "baseline").Acknowledged {
		t.Error("the same deviation asks again")
	}
	l.page(t, "10.77.0.5:18080", "Three")
	l.scan(t, a)
	if f := l.finding(t, "baseline"); f.Acknowledged {
		t.Errorf("a different deviation counts as acknowledged: %s", f.Evidence)
	}
}

func TestAnotherDeviceInheritsNothing(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	mac := func(m string) {
		l.net.Update(func(n *testnet.Net) {
			n.Neigh = []model.Neighbor{{Address: netip.MustParseAddr("10.77.0.5"), MAC: m, Interface: "test0", State: "reachable"}}
		})
	}
	const alice, bob = "00:11:22:33:44:01", "00:11:22:33:44:02"
	mac(alice)
	l.page(t, "10.77.0.5:18080", "Payroll")
	a := l.approve(t, []string{"10.77.0.5"}, 18080)
	l.scan(t, a)
	l.Acknowledge(t.Context(), "finding", l.finding(t, "plaintext").ID)
	e, _ := l.Endpoints(t.Context(), model.Query{})
	x, _ := l.SaveApplication(t.Context(), model.Application{Name: "Payroll"})
	if err := l.Link(t.Context(), x.ID, e.Items[0].ID, "production"); err != nil {
		t.Fatal(err)
	}
	if x, _ = l.Application(t.Context(), x.ID); x.Links[0].NeedsConfirmation {
		t.Error("a fresh link needs confirmation")
	}
	d, _ := l.Devices(t.Context(), model.Query{})
	l.AnnotateDevice(t.Context(), d.Items[0].ID, "alice", true)
	mac(bob)
	l.page(t, "10.77.0.5:18080", "Stranger")
	l.scan(t, a)
	if l.finding(t, "plaintext").Acknowledged {
		t.Error("what was acknowledged for one device counts for another")
	}
	if x, _ = l.Application(t.Context(), x.ID); !x.Links[0].NeedsConfirmation {
		t.Error("the link moved to another device without a word")
	}
	l.Link(t.Context(), x.ID, e.Items[0].ID, "production")
	if x, _ = l.Application(t.Context(), x.ID); x.Links[0].NeedsConfirmation {
		t.Error("confirming again has no effect")
	}
	s, _ := l.Services(t.Context(), model.Query{})
	open := 0
	for _, y := range s.Items {
		if y.State == model.PortOpen {
			open++
		}
	}
	if s.Total != 2 || open != 1 {
		t.Errorf("%d of %d services are open on one port", open, s.Total)
	}
	mac(alice)
	l.scan(t, a)
	mac(bob)
	l.scan(t, a)
	mac(alice)
	l.scan(t, a)
	d, _ = l.Devices(t.Context(), model.Query{})
	for _, y := range d.Items {
		if y.MAC == alice && (y.Label != "alice" || y.Superseded) || y.MAC == bob && !y.Superseded {
			t.Errorf("%+v", y)
		}
	}
	if d.Total != 2 {
		t.Errorf("%d records for two devices", d.Total)
	}
}

func TestEndpointStateOnlyFromQuestionsAsked(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "V")
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<title>S</title>") }))
	defer s.Close()
	l.net.Serve("10.77.0.5:18443", s.Listener.Addr().String())
	l.scan(t, l.approveWith(t, "x", model.ActiveMethods, []string{"wiki.corp"}, []string{"10.77.0.5"}, 18080, 18443))
	r := l.scan(t, l.approveWith(t, "x", []model.Method{model.MethodTCPConnect, model.MethodHTTP}, nil, []string{"10.77.0.5"}, 18080, 18443))
	e, _ := l.Endpoints(t.Context(), model.Query{})
	if e.Total < 3 {
		t.Fatalf("%d endpoints", e.Total)
	}
	for _, x := range e.Items {
		if x.State != model.PortOpen {
			t.Errorf("%s: %s, but nobody asked for it", x.URL, x.State)
		}
	}
	if c := l.changes(t, r.ID); strings.Contains(c, "no-response") {
		t.Errorf("%q", c)
	}
}

func TestLongHostnamesStayDistinct(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "V")
	names := []string{"internal-api-gateway-production-eu-west-1-blue.corp", "internal-api-gateway-production-eu-west-1-green.corp"}
	l.scan(t, l.approveWith(t, "x", model.ActiveMethods, names, []string{"10.77.0.5"}, 18080))
	e, _ := l.Endpoints(t.Context(), model.Query{})
	var got []string
	for _, x := range e.Items {
		got = append(got, x.Hostname)
	}
	slices.Sort(got)
	if !slices.Equal(got, append([]string{""}, names...)) {
		t.Errorf("%q", got)
	}
}

func TestLocalFailuresAreNotAScan(t *testing.T) {
	t.Parallel()
	n := testnet.New()
	dir := filepath.Join(t.TempDir(), "state")
	st, _ := storage.Open(t.Context(), dir, storage.DefaultLimits())
	fail := true
	x := app.New(app.Deps{Store: st, Net: n, Config: config.Default(), Dir: dir, Now: time.Now,
		Dial: func(c context.Context, r model.RouteContext, a netip.AddrPort) (net.Conn, error) {
			if fail {
				return nil, &net.OpError{Op: "dial", Err: syscall.EPERM}
			}
			return n.Dial(c, r, a)
		}})
	defer x.Close()
	l := &lab{App: x, net: n, dir: dir}
	a := l.approve(t, []string{"10.77.0.5"}, 80, 81)
	if r := l.scan(t, a); r.State != model.JobPartial {
		t.Errorf("%s, though every attempt failed on this computer", r.State)
	}
	fail = false
	r := l.scan(t, a)
	if c := l.changes(t, r.ID); strings.Contains(c, "new host") {
		t.Errorf("%q", c)
	}
}

type asnValidity struct{ NotBefore, NotAfter time.Time }
type asnTBS struct {
	Version      int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber *big.Int
	SigAlg       pkix.AlgorithmIdentifier
	Issuer       asn1.RawValue
	Validity     asnValidity
	Subject      asn1.RawValue
	PublicKey    asn1.RawValue
}
type asnCert struct {
	TBS    asnTBS
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

// Go reads this validity, but its end is in the year 10000 in UTC.
func hostileCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	var c asnCert
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		t.Fatal(err)
	}
	c.TBS.Validity.NotAfter = time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("x", -3600))
	if der, err = asn1.Marshal(c); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
}

func TestOneHostileCertificateCostsNothing(t *testing.T) {
	t.Parallel()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<title>S</title>") }))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{hostileCertificate(t)}}
	s.StartTLS()
	defer s.Close()
	l := newLab(t)
	l.net.Serve("10.77.0.5:18443", s.Listener.Addr().String())
	l.page(t, "10.77.0.6:18443", "innocent")
	l.scan(t, l.approve(t, []string{"10.77.0.4/30"}, 18443))
	if e, _ := l.Endpoints(t.Context(), model.Query{}); e.Total != 2 {
		t.Errorf("%d endpoints", e.Total)
	}
}

func TestLabelsSurviveConcurrentScans(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	b := labIn(t, l.dir, l.net)
	a := l.approve(t, []string{"10.77.0.5"}, 80)
	l.scan(t, a)
	d, _ := l.Devices(t.Context(), model.Query{})
	id := d.Items[0].ID
	for range 40 {
		done := make(chan struct{})
		go func() { defer close(done); l.RunScan(context.Background(), a.ID, "", nil) }()
		for ended := false; !ended; {
			want := time.Now().Format("150405.000000000")
			if err := b.AnnotateDevice(t.Context(), id, want, true); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
				ended = true
			default:
			}
			if x, _ := l.Devices(t.Context(), model.Query{Search: want}); x.Total != 1 || x.Items[0].Label != want || !x.Items[0].Reviewed {
				t.Fatal("a label was lost")
			}
		}
	}
}

func TestDisableWhenFull(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	a := l.approve(t, []string{"10.77.0.0/25"}, 80, 81)
	s, err := l.SaveSchedule(t.Context(), model.Schedule{Name: "q", Interval: 15 * time.Minute}, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := l.Usage(t.Context())
	st, err := storage.Open(t.Context(), l.dir, storage.Limits{MaxBytes: u.UsedBytes + 64<<10})
	if err != nil {
		t.Fatal(err)
	}
	x := app.New(app.Deps{Store: st, Net: l.net, Config: config.Default(), Dial: l.net.Dial, Dir: l.dir, Now: func() time.Time { return time.Now().Add(16 * time.Minute) }})
	defer x.Close()
	if err := x.StartMonitor(t.Context()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	for i := 0; ; i++ {
		if _, err := x.SaveApplication(t.Context(), model.Application{Name: "fill", Description: strings.Repeat("x", 900)}); err != nil {
			break
		} else if i > 5000 {
			t.Fatal("no limit")
		}
	}
	for i := 0; ; i++ {
		if err := x.Store.SaveApproval(t.Context(), model.Approval{ID: strings.Repeat("x", 900) + time.Now().String()}); err != nil {
			break
		} else if i > 5000 {
			t.Fatal("no limit")
		}
	}
	if err := x.DisableSchedule(t.Context(), s.ID); err != nil {
		t.Errorf("cannot disable: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	n := len(l.net.Dials())
	time.Sleep(200 * time.Millisecond)
	if y, _ := x.Schedule(t.Context(), s.ID); n == 0 || len(l.net.Dials()) != n || y.State != model.ScheduleDisabled {
		t.Errorf("state %s, connections %d then %d", y.State, n, len(l.net.Dials()))
	}
}

func TestDeletedScheduleStaysDeleted(t *testing.T) {
	t.Parallel()
	for range 25 {
		l := newLab(t)
		a := l.approve(t, []string{"10.77.0.0/28"}, 80)
		s, _ := l.SaveSchedule(t.Context(), model.Schedule{Name: "q", Interval: 15 * time.Minute}, a.ID)
		l.skew = 16 * time.Minute
		l.StartMonitor(t.Context())
		time.Sleep(20 * time.Millisecond)
		if err := l.DeleteSchedule(t.Context(), s.ID); err != nil {
			t.Fatal(err)
		}
		l.StopMonitor()
		if x, err := l.Schedule(t.Context(), s.ID); err == nil {
			t.Fatalf("it came back as %s", x.State)
		}
		l.Close()
	}
}

// Without the gateway's hardware address nothing tells one 10.77.0.0/24 from
// another.
func TestUnidentifiedNetworkIsRefused(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.net.Update(func(n *testnet.Net) { n.GateMAC = "" })
	_, err := l.Preview(t.Context(), model.Scope{Interface: "test0", Targets: []string{"10.77.0.5"}}, model.Profile{Ports: []uint16{80}, Methods: model.ActiveMethods})
	if err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Errorf("%v", err)
	}
}

func TestFindingsGoOutOfDate(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "A")
	a := l.approve(t, []string{"10.77.0.5"}, 18080)
	l.scan(t, a)
	if l.finding(t, "plaintext").Stale {
		t.Error("just observed")
	}
	l.scan(t, l.approve(t, []string{"10.77.0.5"}, 9999)) // says nothing about it
	if l.finding(t, "plaintext").Stale {
		t.Error("a run that did not look makes nothing out of date")
	}
	l.net.Close("10.77.0.5:18080")
	l.scan(t, a)
	if !l.finding(t, "plaintext").Stale {
		t.Error("the page is gone, but the finding is current")
	}
	if s, _ := l.Status(t.Context()); s.OpenFindings != 0 {
		t.Errorf("%d findings ask for attention", s.OpenFindings)
	}
	l.page(t, "10.77.0.5:18080", "A")
	l.scan(t, a)
	if l.finding(t, "plaintext").Stale {
		t.Error("it is back")
	}
}

func TestGlobalBudgetOverlappingJobs(t *testing.T) {
	l := newLab(t) // 50 attempts a second for all jobs together
	a := l.approve(t, []string{"10.77.0.0/26"}, 80)
	b := l.approve(t, []string{"10.77.0.64/26"}, 80)
	for _, x := range []model.Approval{a, b} {
		if _, err := l.StartScan(t.Context(), x.ID); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(time.Second)
	if n := len(l.net.Dials()); n < 25 || n > 62 {
		t.Errorf("%d attempts in one second", n)
	}
}

func TestSuggestionsAndTopologyAreWhole(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.page(t, "10.77.0.5:18080", "A")
	l.scan(t, l.approve(t, []string{"10.77.0.5"}, 18080))
	n, err := l.Topology(t.Context(), "")
	if err != nil || len(n) != 1 || n[0].TotalServices != 1 || n[0].TotalEndpoints != 1 || n[0].Identity.Interface != "test0" {
		t.Errorf("%+v %v", n, err)
	}
}

func TestReportHasBaselineDeviations(t *testing.T) {
	l := newLab(t)
	a := l.approve(t, []string{"10.77.0.5"}, 18080)
	base := l.scan(t, a)
	if err := l.SetBaseline(t.Context(), base.ID); err != nil {
		t.Fatal(err)
	}
	l.page(t, "10.77.0.5:18080", "A")
	l.scan(t, a)
	last := l.scan(t, a) // no change since the previous run, but since the baseline
	r, err := l.BuildReport(t.Context(), []string{last.ID}, report.Disclosure{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(r.Findings, func(f model.Finding) bool { return f.Rule == rules.BaselineRule }) {
		t.Errorf("%+v", r.Findings)
	}
}

func TestNetworkNamesEndWithTheirRuns(t *testing.T) {
	l := newLab(t)
	a := l.approve(t, []string{"10.77.0.5"}, 80)
	run := l.scan(t, a)
	if err := l.NameNetwork(t.Context(), run.NetworkID, "Lab"); err != nil {
		t.Fatal(err)
	}
	if err := l.Store.NameNetwork(t.Context(), run.NetworkID, "lab", l.Now()); err != nil {
		t.Errorf("a network may change its own name: %v", err)
	}
	if err := l.Store.DeleteRun(t.Context(), run.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := l.Store.NetworkNames(t.Context()); err != nil || len(n) != 0 {
		t.Errorf("%v %v", err, n)
	}
}

func TestFindingsOfOneRun(t *testing.T) {
	l := newLab(t)
	s := httptest.NewServer(http.NotFoundHandler()) // a page without encryption is a finding
	t.Cleanup(s.Close)
	l.net.Serve("10.77.0.5:18080", s.Listener.Addr().String())
	run := l.scan(t, l.approve(t, []string{"10.77.0.5"}, 18080))
	for id, want := range map[string]bool{run.ID: true, "": true, "another": false} {
		p, err := l.Store.Findings(t.Context(), model.Query{RunID: id})
		if err != nil || (p.Total > 0) != want {
			t.Errorf("run %q: %v, %d findings", id, err, p.Total)
		}
	}
}

func TestSummaryCountsEverythingThatIsCurrent(t *testing.T) {
	l := newLab(t)
	s := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(s.Close)
	for _, a := range []string{"10.77.0.5:18080", "10.77.0.6:18080", "10.77.0.6:18081"} {
		l.net.Serve(a, s.Listener.Addr().String())
	}
	a := l.approve(t, []string{"10.77.0.5", "10.77.0.6"}, 18080, 18081)
	l.scan(t, a)
	got, err := l.Store.Summary(t.Context(), "")
	if err != nil || len(got.Services) != 1 || got.Services[0].Name != "http" || got.Services[0].Count != 3 || got.Levels[model.LevelInfo] != 3 {
		t.Fatalf("after the first scan: %+v, %v", got, err)
	}
	l.net.Close("10.77.0.6:18081") // no longer open, and its finding no longer holds
	l.scan(t, a)
	got, err = l.Store.Summary(t.Context(), "")
	if err != nil || len(got.Services) != 1 || got.Services[0].Count != 2 || got.Levels[model.LevelInfo] != 2 {
		t.Fatalf("after a service closed: %+v, %v", got, err)
	}
}

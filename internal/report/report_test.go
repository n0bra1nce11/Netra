package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

var at = time.Unix(1800000000, 0).UTC()

const hostile = `<script>alert(1)</script><img src=x onerror=alert(1)>`

func sample() model.Report {
	ev := model.Evidence{Method: model.MethodHTTP, Source: model.SourceNative, ObservedAt: at, ScopeDigest: "digest", Vantage: "10.77.0.2 on lab0", Confidence: model.ConfidenceObserved}
	inferred := ev
	inferred.Confidence = model.ConfidenceInferred
	return model.Report{
		SchemaVersion: 1, GeneratedAt: at, Generator: "netra test",
		Runs: []model.Run{{ID: "run1", State: model.JobPartial, Source: model.SourceNative, StartedAt: at, FinishedAt: at.Add(time.Minute), ScopeName: "Payroll lab", Profile: "web", NetworkID: "net",
			Network: model.NetworkIdentity{Interface: "lab0", InterfaceMAC: "02:00:00:00:00:02", Prefix: "10.77.0.0/24", Gateway: "10.77.0.1", GatewayMAC: "02:00:00:00:00:01"},
			Coverage: model.Coverage{NetworkID: "net", Interface: "lab0", Vantage: "10.77.0.2 on lab0", Methods: model.ActiveMethods, Ports: []uint16{443, 8080}, Planned: 512, Attempted: 100, Truncated: true, Reason: "cancelled",
				Targets: []model.TargetCoverage{{Address: "10.77.0.5", Host: model.HostReachable, Open: []uint16{443}, Untested: []uint16{8080}}, {Address: "10.77.0.50", Host: model.HostUntested}}}}},
		Observations: []model.ReportedFact{
			{RunID: "run1", Observation: model.Observation{ID: "h", Kind: model.KindHost, Address: "10.77.0.5", MAC: "02:00:00:00:00:05", Host: model.HostReachable, Evidence: ev}},
			{RunID: "run1", Observation: model.Observation{ID: "s", Kind: model.KindService, Address: "10.77.0.5", Port: 443, Protocol: "tcp", State: model.PortOpen, Service: &model.ServiceHint{Name: "https", Product: `=HYPERLINK("http://x")`, Confidence: model.ConfidenceInferred}, Evidence: inferred}},
			{RunID: "run1", Observation: model.Observation{ID: "w", Kind: model.KindWeb, Address: "10.77.0.5", Port: 443, Protocol: "tcp", Hostname: "payroll.corp.test", State: model.PortOpen, Evidence: ev,
				Web: &model.WebEvidence{Scheme: "https", Status: 200, Title: hostile, RedirectTo: "https://sso.corp.test/", Headers: map[string]string{"server": "nginx"},
					Certificate: &model.Certificate{Subject: "CN=payroll.corp.test", Issuer: "CN=Corp CA", Names: []string{"payroll.corp.test"}, Fingerprint: "ab"}}}},
		},
		Findings: []model.Finding{{ID: "f", Rule: "plaintext-http", RuleRevision: 1, Level: model.LevelInfo, Title: "T", Address: "10.77.0.5", Port: 443, Evidence: "seen at 10.77.0.5", Confidence: model.ConfidenceObserved, ObservedAt: at,
			Limitation: "L", Recommendation: "R", Applicability: "A"}},
		Changes:      []model.Change{{ID: "c", Kind: model.ChangeIdentity, Subject: "host", Address: "10.77.0.5", Before: "02:00:00:00:00:05", After: "02:00:00:00:00:06", Detail: "D", DetectedAt: at}, {ID: "d", Kind: model.ChangeChanged, Subject: "web", Address: "10.77.0.5", Port: 443, Hostname: "payroll.corp.test", Before: `title "Payroll"`, After: `title "Payroll 2"`, Detail: "D", DetectedAt: at}},
		Applications: []model.Application{{ID: "a", Name: "Payroll portal", Owner: "Sam Example", Team: "Finance"}},
		Limitations:  []string{"Only what answered from here was seen."},
	}
}

func render(t *testing.T, f Format, r model.Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := Render(t.Context(), &b, f, r); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

var formats = []Format{JSON, CSV, HTML}

func TestReportCoverageConfidence(t *testing.T) {
	for _, f := range formats {
		out := render(t, f, sample())
		for _, want := range []string{"partial", "cancelled", "100", "512", "inferred", "observed", "untested", "Only what answered from here was seen.", "2027-01-15"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: %q is missing", f, want)
			}
		}
	}
	if !strings.Contains(render(t, HTML, sample()), "not a list of vulnerabilities") {
		t.Error("the report must say what findings are not")
	}
}

// By default a report says what was found but not where or whose it is.
func TestFieldsAndHostPrivacy(t *testing.T) {
	private := regexp.MustCompile(`10\.77\.|02:00:00|corp\.test|lab0`)
	names := regexp.MustCompile(`(?i)payroll|Sam Example|Finance|Corp CA`)
	for _, f := range formats {
		out := render(t, f, Minimize(sample(), Disclosure{}))
		if m := private.FindString(out) + names.FindString(out); m != "" {
			t.Errorf("%s discloses %q", f, m)
		}
		if !strings.Contains(out, "host-1") || !strings.Contains(out, "443") {
			t.Errorf("%s: hosts must stay distinguishable", f)
		}
		out = render(t, f, Minimize(sample(), Disclosure{Addresses: true}))
		if !strings.Contains(out, "10.77.0.5") || names.MatchString(strings.ReplaceAll(strings.ReplaceAll(out, "payroll.corp.test", ""), "Corp CA", "")) {
			t.Errorf("%s: addresses only", f)
		}
		out = render(t, f, Minimize(sample(), Disclosure{Names: true}))
		if !strings.Contains(out, "Payroll portal") || private.MatchString(out) {
			t.Errorf("%s: names only: %q", f, private.FindString(out))
		}
	}
	// The caller's report must stay as it was.
	r := sample()
	Minimize(r, Disclosure{})
	if r.Observations[2].Web.Title != hostile || r.Runs[0].Coverage.Targets[0].Address != "10.77.0.5" {
		t.Error("minimising changed the original")
	}
}

func TestCSVFormulaNeutralization(t *testing.T) {
	rows, err := csv.NewReader(strings.NewReader(render(t, CSV, sample()))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if len(r) != len(rows[0]) {
			t.Fatalf("uneven row %q", r)
		}
		for _, c := range r {
			if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
				t.Errorf("a spreadsheet would run %q", c)
			}
			found = found || strings.Contains(c, "HYPERLINK")
		}
	}
	if !found {
		t.Error("the text itself should be kept")
	}
}

func TestHostileHTMLInert(t *testing.T) {
	out := render(t, HTML, sample())
	if strings.Contains(out, "<script") || strings.Contains(out, "<img") || !strings.Contains(out, "&lt;script&gt;") {
		t.Error("hostile text was not encoded")
	}
	if !strings.Contains(out, "default-src &#39;none&#39;") && !strings.Contains(out, "default-src 'none'") {
		t.Error("no content security policy")
	}
}

func TestLinkScheme(t *testing.T) {
	r := sample()
	r.Observations[2].Web.Scheme = "javascript"
	if out := render(t, HTML, r); regexp.MustCompile(`(?i)href="?\s*javascript`).MatchString(out) {
		t.Error("an unsafe link")
	}
}

func TestNoExternalResources(t *testing.T) {
	for _, r := range []model.Report{sample(), Minimize(sample(), Disclosure{Addresses: true, Names: true})} {
		if m := regexp.MustCompile(`(?i)(<[^>]*\b(src|href|action|background)\s*=|url\(|@import|<link|<iframe|<form|<object|<embed)`).FindString(render(t, HTML, r)); m != "" {
			t.Errorf("the report refers to something outside itself: %q", m)
		}
	}
}

func TestSyntheticSecretAllFormats(t *testing.T) {
	const secret = "SYNTHETICs3cr3tVALUE"
	r := sample()
	r.Observations[2].Web.Title = "Login password=" + secret
	r.Findings[0].Evidence = "Authorization: Bearer " + secret
	r.Changes[1].Before = "token=" + secret
	for _, f := range formats {
		for _, x := range []model.Report{r, Minimize(r, Disclosure{Addresses: true, Names: true})} {
			if strings.Contains(render(t, f, x), secret) {
				t.Errorf("%s contains the secret", f)
			}
		}
	}
}

func TestEmptyReport(t *testing.T) {
	r := model.Report{SchemaVersion: 1, GeneratedAt: at}
	for _, f := range formats {
		render(t, f, r)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(render(t, JSON, r)), &v); err != nil || v["runs"] == nil || v["findings"] == nil {
		t.Errorf("lists must be lists: %v %v", v, err)
	}
	if err := Render(t.Context(), &bytes.Buffer{}, "pdf", r); err == nil {
		t.Error("accepted an unknown format")
	}
}

func TestApprovedHostnamesAreMinimized(t *testing.T) {
	r := model.Report{Runs: []model.Run{{ID: "r", Coverage: model.Coverage{Hostnames: []model.HostMapping{{Name: "payroll.corp", Address: netip.MustParseAddr("10.77.0.9")}}}}}}
	b, err := json.Marshal(Minimize(r, Disclosure{}))
	if err != nil || strings.Contains(string(b), "payroll") || strings.Contains(string(b), "10.77.0.9") {
		t.Errorf("%s %v", b, err)
	}
}

// Identifiers are digests of what they name. Whoever has the rest of the
// report could try every private address until the digest fits.
func TestIdentifiersCannotBeReversed(t *testing.T) {
	r := sample()
	r.Changes[0].ID, r.Findings[0].ID, r.Findings[0].DeviceID = "c0ffee01", "c0ffee02", "c0ffee03"
	r.Findings[0].EvidenceIDs = []string{"c0ffee01", "h", "c0ffee06"} // the last is not in the report
	r.Applications[0].Links = []model.ApplicationLink{{EndpointID: "c0ffee04"}}
	r.Runs[0].NetworkID, r.Runs[0].Coverage.NetworkID, r.Findings[0].NetworkID, r.Changes[0].NetworkID = "c0ffee05", "c0ffee05", "c0ffee05", "c0ffee05"
	for _, d := range []Disclosure{{}, {Names: true}} {
		m := Minimize(r, d)
		if out := render(t, JSON, m); strings.Contains(out, "c0ffee") {
			t.Errorf("%+v: a digest is in the report", d)
		}
		if e := m.Findings[0].EvidenceIDs; len(e) != 2 || m.Changes[0].ID == "" || e[0] != m.Changes[0].ID || e[1] != m.Observations[0].ID {
			t.Errorf("the evidence lost its references: %v", e)
		}
	}
}

func TestIssuerCannotNameTheHost(t *testing.T) {
	r := sample()
	r.Observations[2].Web.Certificate = &model.Certificate{Subject: "nas01.corp.example", Issuer: "nas01.corp.example"}
	if out := render(t, JSON, Minimize(r, Disclosure{Names: true})); strings.Contains(out, "nas01") {
		t.Error("the issuer of a self-signed certificate is its host")
	}
}

func TestReplacedAddressIsNotAnother(t *testing.T) {
	r := sample()
	r.Observations[2].Web.Title = "see 10.77.0.57 and 10.77.0.5."
	got := Minimize(r, Disclosure{Names: true}).Observations
	for _, o := range got {
		if o.Web != nil && !regexp.MustCompile(`^see \[address\] and host-\d+\.$`).MatchString(o.Web.Title) {
			t.Errorf("%q", o.Web.Title)
		}
	}
}

// Names of any form are hidden where a report has a field for them.
func TestNamesOfEveryFormAreHidden(t *testing.T) {
	for _, x := range [][2]string{{"pc", "wg@home"}, {"db", "büro"}, {"n", "lan!acme"}, {"büro-pc", "acme+dmz"}, {"zeus", "eth0.100"}} {
		r := sample()
		r.Runs[0].Coverage.Interface, r.Runs[0].Network.Interface = x[1], x[1]
		r.Runs[0].Error, r.Runs[0].Coverage.Reason = "the interface "+x[1]+" is gone", "the interface "+x[1]+" is gone"
		r.Observations[2].Hostname, r.Findings[0].Hostname, r.Changes[1].Hostname = x[0], x[0], x[0]
		for _, d := range []Disclosure{{}, {Names: true}} {
			m := Minimize(r, d)
			if h := m.Observations[len(m.Observations)-1].Hostname; !regexp.MustCompile(`^name-\d+$`).MatchString(h) || m.Findings[0].Hostname != h || m.Changes[1].Hostname != h {
				t.Errorf("%q: %q %q %q", x[0], h, m.Findings[0].Hostname, m.Changes[1].Hostname)
			}
			if c := m.Runs[0].Coverage; c.Interface != "interface-1" || c.Reason != "the interface interface-1 is gone" || m.Runs[0].Error != c.Reason {
				t.Errorf("%q: %+v %q", x[1], c, m.Runs[0].Error)
			}
		}
	}
}

// Nothing a server or the user calls a host may change what the report says.
func TestNamesDoNotRewriteTheReport(t *testing.T) {
	for _, word := range []string{"web", "open", "http", "tcp", "observed", "certificate"} {
		r := sample()
		r.Runs[0].Coverage.Interface, r.Runs[0].Network.Interface = word, word
		r.Observations[2].Hostname, r.Changes[1].Hostname = word, word
		r.Observations[2].Web.Certificate.Subject = "Kubernetes Web Service TCP Open Certificate " + word
		r.Observations[2].Web.Certificate.Names = []string{word}
		for _, d := range []Disclosure{{}, {Names: true}} {
			out := render(t, JSON, Minimize(r, d))
			for _, s := range []string{`"kind": "web"`, `"protocol": "tcp"`, `"port_state": "open"`, `"scheme": "https"`, `"method": "http"`, `"rule": "plaintext-http"`, `"confidence": "observed"`} {
				if !strings.Contains(out, s) {
					t.Errorf("%q %+v: %s is gone", word, d, s)
				}
			}
		}
	}
}

func TestAddressesWithoutNamesHideWhatPagesSay(t *testing.T) {
	r := sample()
	w := r.Observations[2].Web
	w.RedirectTo, w.Certificate.Subject = "https://sso.corp.test/Board-minutes/zeus?x=y", "Contoso Board NAS of Zeus"
	m := Minimize(r, Disclosure{Addresses: true}).Observations[2].Web
	if m.RedirectTo != "https://sso.corp.test/" || m.Certificate.Subject != "" {
		t.Errorf("%q %q", m.RedirectTo, m.Certificate.Subject)
	}
	w.Certificate.Subject = "payroll.corp.test"
	if m = Minimize(r, Disclosure{Addresses: true}).Observations[2].Web; m.Certificate.Subject != "payroll.corp.test" {
		t.Errorf("a host name is an address: %q", m.Certificate.Subject)
	}
}

func TestShownTitlesHideKnownHosts(t *testing.T) {
	r := sample()
	r.Observations[2].Web.Title = "Welcome to PAYROLL, 02-00-00-00-00-05 or 0200.0000.0005"
	for _, o := range Minimize(r, Disclosure{Names: true}).Observations {
		if o.Web != nil && o.Web.Title != "Welcome to name-1, [hardware address] or [hardware address]" {
			t.Errorf("%q", o.Web.Title)
		}
	}
}

func TestCertificateTimesAreDates(t *testing.T) {
	r := sample()
	c := r.Observations[2].Web.Certificate
	c.NotBefore, c.NotAfter = at.Add(12345*time.Second), at.Add(99999*time.Second)
	for _, o := range Minimize(r, Disclosure{}).Observations {
		if o.Web != nil && (!o.Web.Certificate.NotBefore.Equal(c.NotBefore.Truncate(24*time.Hour)) || !o.Web.Certificate.NotAfter.Equal(c.NotAfter.Truncate(24*time.Hour))) {
			t.Errorf("the exact times identify a certificate: %+v", o.Web.Certificate)
		}
	}
}

func TestOnlyKnownServicesKeepTheirNames(t *testing.T) {
	for in, want := range map[string][3]string{
		"zeus-hr-payroll": {"other", "", ""}, "ssh": {"ssh", "", ""}, "postgresql": {"postgresql", "", ""}, "microsoft-ds": {"microsoft-ds", "", ""},
	} {
		r := sample()
		r.Observations[1].Service = &model.ServiceHint{Name: in, Confidence: model.ConfidenceObserved}
		if got := Minimize(r, Disclosure{Addresses: true}).Observations[1].Service.Name; got != want[0] {
			t.Errorf("%s: %q", in, got)
		}
	}
	r := sample()
	r.Observations[1].Service = &model.ServiceHint{Name: "http", Product: "Microsoft IIS httpd", Version: "10.0"}
	r.Observations[2].Web.Technologies = []string{"Microsoft IIS", "Zeus Portal", "Apache HTTP Server", "Werkzeug (development server)", "Python http.server (development server)", "Vite (development server)"}
	m := Minimize(r, Disclosure{Addresses: true}).Observations
	if s := m[1].Service; s.Product != "Microsoft IIS httpd" || s.Version != "10.0" {
		t.Errorf("%+v", s)
	}
	if got := m[2].Web.Technologies; len(got) != 5 || got[0] != "Microsoft IIS" || got[2] != "Werkzeug (development server)" {
		t.Errorf("%q", got)
	}
}

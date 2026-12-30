package rules

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

var now = time.Unix(1800000000, 0).UTC()

func run() model.Run { return model.Run{ID: "r", NetworkID: "n", FinishedAt: now} }

func service(port uint16, name string, c model.Confidence) model.Observation {
	return model.Observation{ID: "s1", Kind: model.KindService, Address: "10.0.0.5", Port: port, Protocol: "tcp", State: model.PortOpen,
		Service: &model.ServiceHint{Name: name, Confidence: c}, Evidence: model.Evidence{ObservedAt: now}}
}

func web(scheme string, c *model.Certificate) model.Observation {
	return model.Observation{ID: "w1", Kind: model.KindWeb, Address: "10.0.0.5", Port: 443, Protocol: "tcp", State: model.PortOpen,
		Web: &model.WebEvidence{Scheme: scheme, Status: 200, Certificate: c}, Evidence: model.Evidence{ObservedAt: now}}
}

func eval(t *testing.T, in Input) map[string]model.Finding {
	t.Helper()
	out := map[string]model.Finding{}
	for _, f := range Evaluate(t.Context(), in) {
		if f.ID == "" || f.RuleRevision == 0 || f.Evidence == "" || f.Limitation == "" || f.Recommendation == "" || f.Applicability == "" || f.Confidence == "" || f.RunID != "r" {
			t.Errorf("%s is incomplete: %+v", f.Rule, f)
		}
		text := strings.ToLower(f.Title + f.Evidence + f.Recommendation)
		for _, w := range []string{"compromise", "exploit", "vulnerable", "score", "hacked"} {
			if strings.Contains(text, w) {
				t.Errorf("%s claims too much: %q", f.Rule, w)
			}
		}
		out[f.Rule] = f
	}
	return out
}

func TestPortNotVulnerability(t *testing.T) {
	f := eval(t, Input{Run: run(), Observations: []model.Observation{service(6379, "redis", model.ConfidenceInferred)}})
	x, ok := f["sensitive-service"]
	if len(f) != 1 || !ok || x.Level == model.LevelAttention || x.Confidence != model.ConfidenceInferred || len(x.EvidenceIDs) != 1 {
		t.Errorf("%+v", f)
	}
	if f := eval(t, Input{Run: run(), Observations: []model.Observation{service(22, "ssh", model.ConfidenceObserved)}}); len(f) != 0 {
		t.Errorf("an ordinary open port is a finding: %+v", f)
	}
}

func TestCertExpiryEvidence(t *testing.T) {
	cert := func(d time.Duration) *model.Certificate {
		return &model.Certificate{NotAfter: now.Add(d), Expired: d < 0, Trusted: true, NameMatches: true, Fingerprint: "f"}
	}
	if f := eval(t, Input{Run: run(), Observations: []model.Observation{web("https", cert(-time.Hour))}}); f["certificate-expired"].Level != model.LevelAttention {
		t.Errorf("%+v", f)
	}
	if f := eval(t, Input{Run: run(), Observations: []model.Observation{web("https", cert(10*24*time.Hour))}}); f["certificate-expiring"].Level != model.LevelReview {
		t.Errorf("%+v", f)
	}
	if f := eval(t, Input{Run: run(), Observations: []model.Observation{web("https", cert(90*24*time.Hour))}}); len(f) != 0 {
		t.Errorf("%+v", f)
	}
	c := cert(90 * 24 * time.Hour)
	c.Trusted, c.SelfSigned = false, true
	if f := eval(t, Input{Run: run(), Observations: []model.Observation{web("https", c)}}); f["certificate-validation"].Level != model.LevelInfo {
		t.Errorf("%+v", f)
	}
}

func TestPlaintextAndNewService(t *testing.T) {
	o := web("http", nil)
	f := eval(t, Input{Run: run(), Observations: []model.Observation{o}, Changes: []model.Change{
		{ID: "c", Kind: model.ChangeNew, Subject: "service", Address: "10.0.0.5", Port: 443, DetectedAt: now},
		{ID: "d", Kind: model.ChangeFirstTested, Subject: "service", Address: "10.0.0.6", Port: 443, DetectedAt: now}}})
	if len(f) != 2 || f["plaintext-http"].Level != model.LevelInfo || f["new-service"].Address != "10.0.0.5" {
		t.Errorf("%+v", f)
	}
	o.Web.RedirectTo = "https://10.0.0.5/"
	o.Web.Status = 301
	if f := eval(t, Input{Run: run(), Observations: []model.Observation{o}}); len(f) != 0 {
		t.Errorf("a redirect to HTTPS is a finding: %+v", f)
	}
}

func TestBaselineDeviation(t *testing.T) {
	f := eval(t, Input{Run: run(), Baseline: []model.Change{
		{ID: "c", Kind: model.ChangeNew, Subject: "service", Address: "10.0.0.5", Port: 443, DetectedAt: now},
		{ID: "u", Kind: model.ChangeUnknown, Subject: "service", Address: "10.0.0.7", Port: 1, DetectedAt: now}}})
	if len(f) != 1 || f["baseline-deviation"].Address != "10.0.0.5" {
		t.Errorf("%+v", f)
	}
}

func TestUnavailableEvidence(t *testing.T) {
	r := run()
	r.Coverage = model.Coverage{Truncated: true, Planned: 10, Attempted: 4, Reason: "cancelled"}
	if f := eval(t, Input{Run: r}); f["incomplete-coverage"].Level != model.LevelInfo {
		t.Errorf("%+v", f)
	}
}

func TestDeterministic(t *testing.T) {
	in := Input{Run: run(), Observations: []model.Observation{service(6379, "redis", model.ConfidenceInferred), web("http", nil)}}
	if a, b := Evaluate(t.Context(), in), Evaluate(t.Context(), in); !reflect.DeepEqual(a, b) {
		t.Errorf("%+v\n%+v", a, b)
	}
	other := in
	other.Run.ID = "r2" // the same subject keeps its identity, for deduplication
	if a, b := Evaluate(t.Context(), in), Evaluate(t.Context(), other); a[0].ID != b[0].ID {
		t.Error("the finding's ID depends on the run")
	}
}

// Servers that expect encryption answer a plain request with 400.
func TestRefusedPlainRequestIsNoPage(t *testing.T) {
	o := model.Observation{ID: "o", Kind: model.KindWeb, Address: "10.77.0.5", Port: 443, Web: &model.WebEvidence{Scheme: "http", Status: 400}}
	if f := Evaluate(t.Context(), Input{Observations: []model.Observation{o}}); len(f) != 0 {
		t.Errorf("%+v", f)
	}
}

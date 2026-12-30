// Package rules turns evidence into findings: things worth a person's look,
// with the evidence and its limits. A finding is not a vulnerability and
// there is no overall score.
package rules

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// ExpiryNotice is how long before its end a certificate becomes a finding.
const ExpiryNotice = 30 * 24 * time.Hour

// Input is what the rules look at.
type Input struct {
	Run          model.Run
	Observations []model.Observation
	Changes      []model.Change // since the previous comparable run
	Baseline     []model.Change // since the user's baseline, if there is one
}

type sensitive struct{ kind, advice string }

var sensitiveServices = map[string]sensitive{}

func init() {
	for kind, names := range map[string][]string{
		"data store":     {"mysql", "postgresql", "redis", "mongodb", "memcached", "mssql", "oracle", "elasticsearch", "etcd"},
		"administration": {"docker", "kubernetes", "winrm", "rdp", "vnc", "telnet"},
		"message broker": {"amqp", "kafka", "mqtt"},
	} {
		for _, n := range names {
			sensitiveServices[n] = sensitive{kind, "Check that the service is meant to be reachable from here and asks for authentication."}
		}
	}
}

var sensitiveTech = []string{"development server", "Adminer", "phpMyAdmin", "pgAdmin", "Portainer", "Jenkins", "Kibana", "Prometheus"}

// BaselineRule names the rule about differences from the user's baseline.
const BaselineRule = "baseline-deviation"

// id is the same for the same rule and subject in every run.
func id(network, rule, about, addr string, port uint16, host string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{rule, about, network, addr, fmt.Sprint(port), host}, "\n")))
	return hex.EncodeToString(h[:12])
}

// OutOfDate reports whether a run that did not yield f again shows that f no
// longer applies. A run that did not look says nothing. baseline says whether
// the run was compared with the user's baseline.
func OutOfDate(run model.Run, f model.Finding, baseline bool) bool {
	c := run.Coverage
	gone := c.Tested(f.Address, f.Port) && c.State(f.Address, f.Port) != model.PortOpen
	t, _ := c.Target(f.Address)
	switch f.Rule {
	case "incomplete-coverage":
		return c.Complete() && f.ID == id(run.NetworkID, f.Rule, run.ScopeName+"\n"+run.Profile, "", 0, "")
	case "new-host":
		return t.Host == model.HostUnresponsive
	case "new-service":
		return gone
	case BaselineRule:
		switch {
		case !baseline:
			return false
		case f.Port == 0:
			return t.Host == model.HostReachable || t.Host == model.HostUnresponsive
		case f.Hostname != "":
			return gone || c.Asked("https", f.Address, f.Hostname, f.Port)
		}
		return gone || c.State(f.Address, f.Port) == model.PortOpen && !slices.Contains(t.Unidentified, f.Port)
	case "sensitive-service":
		return gone || c.State(f.Address, f.Port) == model.PortOpen && !slices.Contains(t.Unidentified, f.Port) && slices.Contains(c.Methods, model.MethodGreeting)
	}
	scheme := "http"
	if strings.HasPrefix(f.Rule, "certificate-") {
		scheme = "https"
	}
	return gone || c.Asked(scheme, f.Address, f.Hostname, f.Port)
}

// Evaluate applies every rule. It is deterministic and uses nothing but its
// input.
func Evaluate(ctx context.Context, in Input) []model.Finding {
	out := []model.Finding{}
	addAbout := func(about, rule string, level model.FindingLevel, addr string, port uint16, host string, f model.Finding) {
		f.ID, f.Rule, f.RuleRevision, f.Level, f.Address, f.Port, f.Hostname, f.RunID, f.Occurrences = id(in.Run.NetworkID, rule, about, addr, port, host), rule, 1, level, addr, port, host, in.Run.ID, 1
		f.NetworkID = in.Run.NetworkID
		if f.ObservedAt.IsZero() {
			f.ObservedAt = in.Run.FinishedAt
		}
		if f.EvidenceIDs == nil {
			f.EvidenceIDs = []string{}
		}
		out = append(out, f)
	}
	add := func(rule string, level model.FindingLevel, addr string, port uint16, host string, f model.Finding) {
		addAbout("", rule, level, addr, port, host, f)
	}
	for _, c := range in.Changes {
		if c.Kind == model.ChangeNew && (c.Subject == "service" || c.Subject == "host") {
			add("new-"+c.Subject, model.LevelReview, c.Address, c.Port, c.Hostname, model.Finding{Title: "New " + c.Subject + " observed", EvidenceIDs: []string{c.ID},
				Evidence: strings.TrimSpace(c.After + ": " + c.Detail), Confidence: model.ConfidenceObserved, ObservedAt: c.DetectedAt,
				Applicability: "Networks where new " + c.Subject + "s are expected to be announced.",
				Limitation:    "It may have been there before without answering when the earlier run looked.", Recommendation: "Find out who runs it, then mark it as reviewed."})
		}
	}
	for _, c := range in.Baseline {
		if c.Kind == model.ChangeNew || c.Kind == model.ChangeChanged || c.Kind == model.ChangeRefused || c.Kind == model.ChangeIdentity {
			addAbout(c.Subject, BaselineRule, model.LevelReview, c.Address, c.Port, c.Hostname, model.Finding{Title: "Differs from your baseline", EvidenceIDs: []string{c.ID},
				Evidence: fmt.Sprintf("%s %s: %s (baseline: %s; now: %s)", c.Subject, c.Kind, c.Detail, cmp.Or(c.Before, "nothing"), cmp.Or(c.After, "nothing")), Confidence: model.ConfidenceObserved, ObservedAt: c.DetectedAt,
				Applicability: "The baseline run you chose for this network.", Limitation: "The baseline is only as right as the network was when it was recorded.",
				Recommendation: "If the difference is intended, choose a new baseline."})
		}
	}
	for _, o := range in.Observations {
		if ctx.Err() != nil {
			break
		}
		ids, at := []string{o.ID}, o.Evidence.ObservedAt
		if o.Kind == model.KindService && o.Service != nil {
			if s, ok := sensitiveServices[o.Service.Name]; ok {
				ev := "The service identified itself as " + o.Service.Name + "."
				if o.Service.Confidence != model.ConfidenceObserved {
					ev = fmt.Sprintf("Port %d is open. By convention it is used for %s; the service itself was not identified.", o.Port, o.Service.Name)
				}
				add("sensitive-service", model.LevelReview, o.Address, o.Port, "", model.Finding{Title: "Reachable " + s.kind + " service", EvidenceIDs: ids, Evidence: ev, ObservedAt: at,
					Confidence: o.Service.Confidence, Applicability: "Services usually meant for a few clients only.",
					Limitation: "An open port says nothing about authentication or configuration.", Recommendation: s.advice})
			}
		}
		if o.Kind != model.KindWeb || o.Web == nil {
			continue
		}
		w := o.Web
		if w.Scheme == "http" && w.Status != 400 && !(w.Status >= 300 && w.Status < 400 && strings.HasPrefix(w.RedirectTo, "https://")) {
			add("plaintext-http", model.LevelInfo, o.Address, o.Port, o.Hostname, model.Finding{Title: "Web page without encryption", EvidenceIDs: ids, ObservedAt: at, Confidence: model.ConfidenceObserved,
				Evidence: fmt.Sprintf("The root page answered over plain HTTP with status %d.", w.Status), Applicability: "Pages that carry logins or internal data.",
				Limitation: "Only the root page was requested. Whether it matters depends on what the application carries.", Recommendation: "Prefer HTTPS if people log in here."})
		}
		for _, t := range w.Technologies {
			if slices.ContainsFunc(sensitiveTech, func(s string) bool { return strings.Contains(t, s) }) {
				add("admin-or-development-page", model.LevelReview, o.Address, o.Port, o.Hostname, model.Finding{Title: "Administration or development page", EvidenceIDs: ids, ObservedAt: at,
					Confidence: model.ConfidenceObserved, Evidence: "The page describes itself as " + t + ".", Applicability: "Tools meant for operators and developers.",
					Limitation: "Titles and headers can say anything.", Recommendation: "Check that it is meant to be reachable from here."})
				break
			}
		}
		if c := w.Certificate; c != nil {
			left := c.NotAfter.Sub(at)
			end := c.NotAfter.Format("2006-01-02")
			switch {
			case c.Expired:
				add("certificate-expired", model.LevelAttention, o.Address, o.Port, o.Hostname, model.Finding{Title: "Certificate outside its validity period", EvidenceIDs: ids, ObservedAt: at,
					Confidence: model.ConfidenceObserved, Evidence: fmt.Sprintf("Valid from %s to %s.", c.NotBefore.Format("2006-01-02"), end), Applicability: "Any client that checks certificates.",
					Limitation: "Depends on this computer's clock.", Recommendation: "Renew the certificate."})
			case left < ExpiryNotice:
				add("certificate-expiring", model.LevelReview, o.Address, o.Port, o.Hostname, model.Finding{Title: "Certificate ends soon", EvidenceIDs: ids, ObservedAt: at,
					Confidence: model.ConfidenceObserved, Evidence: "Valid until " + end + ".", Applicability: "Any client that checks certificates.",
					Limitation: "Automatic renewal may already be set up.", Recommendation: "Check that the certificate will be renewed."})
			}
			if !c.Expired && (!c.Trusted || !c.NameMatches) {
				add("certificate-validation", model.LevelInfo, o.Address, o.Port, o.Hostname, model.Finding{Title: "Certificate does not validate here", EvidenceIDs: ids, ObservedAt: at,
					Confidence: model.ConfidenceObserved, Evidence: "The certificate is " + cmp.Or(c.ValidationDetail, "not valid for this address") + ".",
					Applicability:  "Services that are used by name with a public or company authority.",
					Limitation:     "Normal for internal services, and always so if the page is meant to be opened by a name that was not in the scope.",
					Recommendation: "If people use this service, give it a certificate their computers trust."})
			}
		}
	}
	if c := in.Run.Coverage; c.Truncated {
		addAbout(in.Run.ScopeName+"\n"+in.Run.Profile, "incomplete-coverage", model.LevelInfo, "", 0, "", model.Finding{Title: "The run is incomplete", Evidence: fmt.Sprintf("%d of %d planned attempts were made (%s).", c.Attempted, c.Planned, cmp.Or(c.Reason, "no reason recorded")),
			Confidence: model.ConfidenceObserved, Applicability: "Every conclusion from this run.", Limitation: "What was not tested is unknown, not absent.",
			Recommendation: "Repeat the scan with a smaller scope or fewer ports."})
	}
	slices.SortFunc(out, func(a, b model.Finding) int {
		return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Address, b.Address), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Hostname, b.Hostname))
	})
	return slices.CompactFunc(out, func(a, b model.Finding) bool { return a.ID == b.ID })
}

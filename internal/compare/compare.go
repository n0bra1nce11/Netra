// Package compare finds differences between two runs. It reports only what
// both runs could have seen: whatever one of them did not test is unknown.
package compare

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// ErrIncomparable is returned for runs whose differences would mean nothing.
var ErrIncomparable = errors.New("the runs cannot be compared: they differ in network, interface or method, or share no target")

type svcKey struct {
	addr, proto string
	port        uint16
}

type webKey struct {
	addr, scheme, host string
	port               uint16
}

type index struct {
	svc map[svcKey]model.Observation
	web map[webKey]model.Observation
	mac map[string]string
}

func build(obs []model.Observation) index {
	x := index{map[svcKey]model.Observation{}, map[webKey]model.Observation{}, map[string]string{}}
	for _, o := range obs {
		switch o.Kind {
		case model.KindHost:
			x.mac[o.Address] = o.MAC
		case model.KindService:
			x.svc[svcKey{o.Address, o.Protocol, o.Port}] = o
		case model.KindWeb:
			x.web[webKey{o.Address, o.Web.Scheme, o.Hostname, o.Port}] = o
		}
	}
	return x
}

// Compare lists the differences from one run to a later one.
func Compare(before, after model.Run, prior, current []model.Observation) ([]model.Change, error) {
	if !before.Coverage.CanCompare(after.Coverage) {
		return nil, ErrIncomparable
	}
	was, is := build(prior), build(current)
	out := []model.Change{}
	add := func(k model.ChangeKind, subject, addr string, port uint16, host, from, to, detail string) {
		h := sha256.Sum256([]byte(strings.Join([]string{before.ID, after.ID, string(k), subject, addr, fmt.Sprint(port), host, detail}, "\n")))
		out = append(out, model.Change{ID: hex.EncodeToString(h[:12]), Kind: k, NetworkID: after.Coverage.NetworkID, Subject: subject, Address: addr, Port: port, Hostname: host, Before: from, After: to,
			Detail: detail, BeforeRunID: before.ID, AfterRunID: after.ID, DetectedAt: after.FinishedAt})
	}
	replaced := map[string]bool{}
	for addr, m := range is.mac {
		if old := was.mac[addr]; m != "" && old != "" && m != old {
			replaced[addr] = true
			add(model.ChangeIdentity, "host", addr, 0, "", old, m, "a different hardware address holds this IP address; it may be another device")
		}
	}

	// A host is known by the ports it answers on, so its silence counts only if
	// one of them was tried.
	silent := func(c model.Coverage, t model.TargetCoverage) bool {
		return slices.ContainsFunc(slices.Concat(t.Open, t.Closed), func(p uint16) bool { return c.State(t.Address, p) == model.PortNoResponse })
	}
	for _, t := range before.Coverage.Targets {
		now, tested := after.Coverage.Target(t.Address)
		if t.Host != model.HostReachable {
			continue
		}
		if tested && (now.Host == model.HostUnresponsive || now.Host == model.HostPreviously) && !silent(after.Coverage, t) {
			add(model.ChangeUnknown, "host", t.Address, 0, "", string(t.Host), string(now.Host), "no answer, but the later run did not try the ports it answered on")
		} else if tested && (now.Host == model.HostUnresponsive || now.Host == model.HostPreviously) {
			add(model.ChangeNoResponse, "host", t.Address, 0, "", string(t.Host), string(now.Host), "no answer in the later run; this does not show that the device is gone")
		}
	}
	for _, t := range after.Coverage.Targets {
		if t.Host != model.HostReachable {
			continue
		}
		old, tested := before.Coverage.Target(t.Address)
		switch {
		case !tested || old.Host == model.HostUntested:
			add(model.ChangeFirstTested, "host", t.Address, 0, "", "untested", string(t.Host), "answers; the earlier run did not test this address")
		case old.Host != model.HostReachable && !silent(before.Coverage, t):
			add(model.ChangeFirstTested, "host", t.Address, 0, "", string(old.Host), string(t.Host), "answers; the earlier run got no result from the ports it answers on")
		case old.Host != model.HostReachable:
			add(model.ChangeNew, "host", t.Address, 0, "", string(old.Host), string(t.Host), "answers now and did not in the earlier run")
		}
	}

	for k, o := range was.svc {
		if n, ok := is.svc[k]; ok {
			a, b := o.Service, n.Service
			if a != nil && b != nil && a.Confidence == model.ConfidenceObserved && b.Confidence == model.ConfidenceObserved && describe(a) != describe(b) {
				add(model.ChangeChanged, "service", k.addr, k.port, "", describe(a), describe(b), "the service identifies itself differently")
			}
			continue
		}
		state := after.Coverage.State(k.addr, k.port)
		if k.proto != "tcp" {
			state = model.PortUntested
		}
		from := describe(o.Service)
		switch {
		case replaced[k.addr]:
			add(model.ChangeUnknown, "service", k.addr, k.port, "", from, string(state), "another device may hold the address, so nothing is known about the earlier service")
		case state == model.PortClosed:
			add(model.ChangeRefused, "service", k.addr, k.port, "", from, string(state), "was open; the connection is refused now, as seen from this computer")
		case state == model.PortNoResponse:
			add(model.ChangeNoResponse, "service", k.addr, k.port, "", from, string(state), "was open; there is no answer now, which does not show that the service is gone")
		default:
			add(model.ChangeUnknown, "service", k.addr, k.port, "", from, string(state), "was open; the later run did not test it")
		}
	}
	for k, o := range is.svc {
		if _, ok := was.svc[k]; ok {
			continue
		}
		state := before.Coverage.State(k.addr, k.port)
		if state.Conclusive() || state == model.PortNoResponse {
			add(model.ChangeNew, "service", k.addr, k.port, "", string(state), describe(o.Service), "open now and not in the earlier run")
		} else {
			add(model.ChangeFirstTested, "service", k.addr, k.port, "", string(state), describe(o.Service), "open; the earlier run did not test this port")
		}
	}

	for k, o := range was.web {
		if n, ok := is.web[k]; ok {
			if from, to := webDiff(o.Web, n.Web); from != "" || to != "" {
				add(model.ChangeChanged, "web", k.addr, k.port, k.host, from, to, "the page or its certificate differs")
			}
			continue
		}
		// If the port itself is not open any more, the service says so.
		if after.Coverage.Asked(k.scheme, k.addr, k.host, k.port) && !replaced[k.addr] {
			add(model.ChangeNoResponse, "web", k.addr, k.port, k.host, k.scheme, "", "the port is open, but this endpoint did not answer as before")
		}
	}
	for k, o := range is.web {
		if _, ok := was.web[k]; ok || before.Coverage.State(k.addr, k.port) != model.PortOpen {
			continue
		}
		if before.Coverage.Asked(k.scheme, k.addr, k.host, k.port) {
			add(model.ChangeNew, "web", k.addr, k.port, k.host, "", k.scheme+" "+o.Web.Title, "a web endpoint answers on a port that was open before")
		} else {
			add(model.ChangeFirstTested, "web", k.addr, k.port, k.host, "", k.scheme+" "+o.Web.Title, "answers; the earlier run did not ask for it")
		}
	}
	slices.SortFunc(out, func(a, b model.Change) int {
		return cmp.Or(cmp.Compare(a.Address, b.Address), cmp.Compare(a.Port, b.Port), cmp.Compare(rank[a.Subject], rank[b.Subject]),
			cmp.Compare(a.Hostname, b.Hostname), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

var rank = map[string]int{"host": 0, "service": 1, "web": 2}

func describe(h *model.ServiceHint) string {
	if h == nil || h.Name == "" {
		return "unidentified service"
	}
	s := strings.Join(strings.Fields(h.Name+" "+h.Product+" "+h.Version), " ")
	if h.Confidence == model.ConfidenceInferred {
		s += " (inferred from the port)"
	}
	return s
}

func webDiff(a, b *model.WebEvidence) (from, to string) {
	var f, t []string
	diff := func(name, x, y string) {
		if x != y {
			f, t = append(f, fmt.Sprintf("%s %q", name, x)), append(t, fmt.Sprintf("%s %q", name, y))
		}
	}
	diff("title", a.Title, b.Title)
	diff("status", fmt.Sprint(a.Status), fmt.Sprint(b.Status))
	diff("server", a.Headers["server"], b.Headers["server"])
	diff("redirect", a.RedirectTo, b.RedirectTo)
	fp := func(w *model.WebEvidence) string {
		if w.Certificate == nil || len(w.Certificate.Fingerprint) < 16 {
			if w.Certificate != nil {
				return w.Certificate.Fingerprint
			}
			return ""
		}
		return w.Certificate.Fingerprint[:16]
	}
	diff("certificate", fp(a), fp(b))
	return strings.Join(f, ", "), strings.Join(t, ", ")
}

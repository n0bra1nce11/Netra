// Package adapter reads the results of an external scanner. It opens no
// connection, starts no program, and does not touch the live inventory.
package adapter

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
)

// ErrTooLarge is returned for a file beyond the limits.
var ErrTooLarge = errors.New("the import is larger than the limit")

// ImportLimits bounds an import.
type ImportLimits struct {
	MaxBytes int64
	MaxHosts int
	MaxPorts int // over all hosts
	MaxDepth int
}

// DefaultLimits returns the limits used outside tests.
func DefaultLimits() ImportLimits {
	return ImportLimits{MaxBytes: 32 << 20, MaxHosts: 4096, MaxPorts: 50000, MaxDepth: 16}
}

type limited struct {
	r    io.Reader
	left int64
	ctx  context.Context
}

func (l *limited) Read(p []byte) (int, error) {
	if err := l.ctx.Err(); err != nil {
		return 0, err
	}
	if l.left <= 0 {
		return 0, ErrTooLarge
	}
	n, err := l.r.Read(p[:min(int64(len(p)), l.left)])
	l.left -= int64(n)
	return n, err
}

var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
}

func id() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // documented never to happen
	}
	return hex.EncodeToString(b)
}

// Import reads Nmap XML. The run it returns belongs to no network, so it is
// never compared or merged with a live one. Errors never quote the file.
func Import(ctx context.Context, r io.Reader, lim ImportLimits) (model.Run, []model.Observation, error) {
	sum := sha256.New()
	lr := &limited{r: io.TeeReader(r, sum), left: lim.MaxBytes, ctx: ctx}
	doc, err := parseNmap(lr, lim)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return model.Run{}, nil, err
	}
	digest := "import:" + hex.EncodeToString(sum.Sum(nil))
	now := time.Now()
	run := model.Run{SchemaVersion: model.SchemaVersion, ID: id(), Source: model.SourceImport, State: model.JobCompleted,
		StartedAt: doc.start, FinishedAt: doc.end, Profile: "nmap import",
		Coverage: model.Coverage{Vantage: "import of an Nmap file; original vantage unknown", ScopeDigest: digest, Methods: []model.Method{model.MethodImport}}}
	for _, at := range []time.Time{run.StartedAt, run.FinishedAt} {
		if !at.IsZero() && (at.After(now.Add(24*time.Hour)) || at.Year() < 1995) {
			return model.Run{}, nil, errors.New("the import has no plausible time")
		}
	}
	if run.FinishedAt.Before(run.StartedAt) {
		run.FinishedAt = run.StartedAt
	}
	cov := &run.Coverage
	var out []model.Observation
	skipped, rest := 0, 0
	for _, h := range doc.hosts {
		if !slices.ContainsFunc(private, func(p netip.Prefix) bool { return p.Contains(h.addr) }) {
			skipped++
			continue
		}
		at := h.end
		if at.IsZero() {
			at = run.FinishedAt
		}
		if at.IsZero() || at.After(now.Add(24*time.Hour)) || at.Year() < 1995 {
			return model.Run{}, nil, errors.New("the import has a host without a plausible time")
		}
		if _, ok := cov.Target(h.addr.String()); ok {
			return model.Run{}, nil, errors.New("the import lists an address twice")
		}
		obs := func(kind model.ObservationKind, port uint16, c model.Confidence) model.Observation {
			return model.Observation{ID: id()[:16], Kind: kind, Address: h.addr.String(), Port: port,
				Evidence: model.Evidence{Method: model.MethodImport, Source: model.SourceImport, ObservedAt: at.UTC(), ScopeDigest: digest, Vantage: cov.Vantage, Confidence: c}}
		}
		t := model.TargetCoverage{Address: h.addr.String(), Host: model.HostUnknown}
		for _, p := range h.ports {
			if p.proto == "tcp" {
				cov.Ports = append(cov.Ports, p.port)
				switch p.state {
				case model.PortOpen:
					t.Open = append(t.Open, p.port)
				case model.PortClosed:
					t.Closed = append(t.Closed, p.port)
				default:
					t.NoResponse = append(t.NoResponse, p.port)
				}
			}
			if p.state != model.PortOpen {
				continue
			}
			o := obs(model.KindService, p.port, model.ConfidenceObserved)
			o.Protocol, o.State = p.proto, p.state
			o.Service = &model.ServiceHint{Name: p.name, Product: p.product, Version: p.version, Confidence: model.ConfidenceUnknown, Basis: "imported"}
			switch {
			case p.name != "" && p.probed:
				o.Service.Confidence, o.Service.Basis = model.ConfidenceObserved, "identified by the imported scan"
			case p.name != "":
				o.Service.Confidence, o.Service.Basis = model.ConfidenceInferred, "port number convention, from the imported scan"
			}
			out = append(out, sanitize.Observation(o))
		}
		if h.up {
			t.Host = model.HostReachable
			o := obs(model.KindHost, 0, model.ConfidenceObserved)
			o.Host, o.MAC, o.Hostname = model.HostReachable, h.mac, h.name
			out = append(out, sanitize.Observation(o))
		}
		cov.Targets = append(cov.Targets, t)
		rest += h.rest
		if run.StartedAt.IsZero() || at.Before(run.StartedAt) {
			run.StartedAt = at.UTC()
		}
		cov.Attempted += h.rest + len(t.Open) + len(t.Closed) + len(t.NoResponse)
	}
	slices.Sort(cov.Ports)
	cov.Ports = slices.Compact(cov.Ports)
	cov.Planned = cov.Attempted
	if !doc.finished {
		run.State, cov.Truncated, cov.Reason = model.JobPartial, true, "the imported scan did not finish"
	}
	if run.StartedAt.IsZero() {
		return model.Run{}, nil, errors.New("the import has no plausible time")
	}
	if run.FinishedAt.Before(run.StartedAt) {
		run.FinishedAt = run.StartedAt
	}
	if rest > 0 {
		cov.Reason = fmt.Sprintf("%s%d ports without an open answer are only counted in the file, not named; they show as untested", join(cov.Reason), rest)
	}
	if skipped > 0 {
		cov.Reason = fmt.Sprintf("%s%d addresses that are not private IPv4 were left out", join(cov.Reason), skipped)
	}
	for _, o := range out {
		if err := model.ValidateObservation(o); err != nil {
			return model.Run{}, nil, err
		}
	}
	run.Observations = len(out)
	return run, out, nil
}

func join(s string) string {
	if s == "" {
		return ""
	}
	return s + "; "
}

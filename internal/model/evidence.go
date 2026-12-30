package model

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"
)

// Confidence says how a statement is known.
type Confidence string

// Confidence levels.
const (
	ConfidenceObserved Confidence = "observed"       // the target's own answer shows it
	ConfidenceInferred Confidence = "inferred"       // a convention suggests it
	ConfidenceUnknown  Confidence = "unknown"        // nothing supports a statement
	ConfidenceUser     Confidence = "user-confirmed" // the user says so
)

// Source says who obtained the evidence.
type Source string

// Sources.
const (
	SourceNative Source = "native"
	SourceImport Source = "import"
)

// Evidence is the provenance every observation carries.
type Evidence struct {
	Method      Method     `json:"method"`
	Source      Source     `json:"source"`
	ObservedAt  time.Time  `json:"observed_at"`
	ScopeDigest string     `json:"scope_digest"`
	Vantage     string     `json:"vantage"`
	Confidence  Confidence `json:"confidence"`
	Note        string     `json:"note,omitempty"`
	// Redacted is set when something was removed before storage.
	Redacted bool `json:"redacted,omitempty"`
}

// Validate rejects evidence that lacks any part of its provenance.
func (e Evidence) Validate() error {
	switch {
	case !slices.Contains(ActiveMethods, e.Method) && e.Method != MethodNeighbor && e.Method != MethodImport:
		return fmt.Errorf("evidence: unknown method %q", e.Method)
	case e.Source != SourceNative && e.Source != SourceImport:
		return fmt.Errorf("evidence: unknown source %q", e.Source)
	case e.ObservedAt.IsZero():
		return errors.New("evidence: no observation time")
	case e.ScopeDigest == "":
		return errors.New("evidence: no scope")
	case e.Vantage == "":
		return errors.New("evidence: no vantage")
	}
	switch e.Confidence {
	case ConfidenceObserved, ConfidenceInferred, ConfidenceUnknown, ConfidenceUser:
		return nil
	}
	return fmt.Errorf("evidence: unknown confidence %q", e.Confidence)
}

// PortState is what one attempt showed about a port.
type PortState string

// Port states. Untested is the zero value's meaning.
const (
	PortOpen       PortState = "open"
	PortClosed     PortState = "closed"      // refused, as seen from this vantage
	PortNoResponse PortState = "no-response" // filtered, dropped or absent
	PortError      PortState = "error"
	PortUntested   PortState = "untested"
)

// Conclusive reports whether the target itself answered.
func (s PortState) Conclusive() bool { return s == PortOpen || s == PortClosed }

// HostState is what is known about an address.
type HostState string

// Host states.
const (
	HostReachable    HostState = "reachable"
	HostPreviously   HostState = "previously-observed" // only an existing neighbour entry
	HostUnresponsive HostState = "unresponsive"
	HostUntested     HostState = "untested"
	HostUnknown      HostState = "unknown"
)

// Known reports whether the address answered in this run.
func (s HostState) Known() bool { return s == HostReachable }

// ObservationKind is the subject of an observation.
type ObservationKind string

// Observation kinds.
const (
	KindHost    ObservationKind = "host"
	KindService ObservationKind = "service"
	KindWeb     ObservationKind = "web"
)

// ServiceHint names a service and says how well that name is supported.
type ServiceHint struct {
	Name       string     `json:"name"`
	Product    string     `json:"product,omitempty"`
	Version    string     `json:"version,omitempty"`
	Confidence Confidence `json:"confidence"`
	Basis      string     `json:"basis,omitempty"`
}

// Certificate is selected certificate metadata.
type Certificate struct {
	Subject          string    `json:"subject,omitempty"`
	Issuer           string    `json:"issuer,omitempty"`
	Names            []string  `json:"names,omitempty"`
	NotBefore        time.Time `json:"not_before"`
	NotAfter         time.Time `json:"not_after"`
	SelfSigned       bool      `json:"self_signed"`
	Expired          bool      `json:"expired"`
	NameMatches      bool      `json:"name_matches"`
	Trusted          bool      `json:"trusted"`
	ValidationDetail string    `json:"validation_detail,omitempty"`
	Fingerprint      string    `json:"fingerprint_sha256"`
	TLSVersion       string    `json:"tls_version,omitempty"`
}

// WebEvidence is selected metadata of the root page of an endpoint. It never
// holds a body.
type WebEvidence struct {
	Scheme       string            `json:"scheme"`
	Status       int               `json:"status"`
	Title        string            `json:"title,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	RedirectTo   string            `json:"redirect_to,omitempty"`
	Technologies []string          `json:"technologies,omitempty"`
	Certificate  *Certificate      `json:"certificate,omitempty"`
	Truncated    bool              `json:"truncated,omitempty"`
}

// Observation is one fact about a target at a time.
type Observation struct {
	ID       string          `json:"id"`
	Kind     ObservationKind `json:"kind"`
	Address  string          `json:"address"`
	Port     uint16          `json:"port,omitempty"`
	Protocol string          `json:"protocol,omitempty"`
	Hostname string          `json:"hostname,omitempty"`
	Host     HostState       `json:"host_state,omitempty"`
	State    PortState       `json:"port_state,omitempty"`
	MAC      string          `json:"mac,omitempty"`
	Service  *ServiceHint    `json:"service,omitempty"`
	Web      *WebEvidence    `json:"web,omitempty"`
	Evidence Evidence        `json:"evidence"`
}

// Limits on what a single observation may hold.
const (
	MaxText      = 512
	MaxHeaders   = 16
	MaxCertNames = 32
)

func textOK(s string) bool {
	if len(s) > MaxText || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// storable reports whether a time can be written as JSON.
func storable(t time.Time) bool { y := t.Year(); return y >= 0 && y <= 9999 }

// ValidateObservation is the last check before an observation is stored.
func ValidateObservation(o Observation) error {
	if err := o.Evidence.Validate(); err != nil {
		return err
	}
	a, err := netip.ParseAddr(o.Address)
	if err != nil || a.String() != o.Address || a.Zone() != "" {
		return errors.New("observation: address is not a canonical IP address")
	}
	if !storable(o.Evidence.ObservedAt) {
		return errors.New("observation: the time cannot be recorded")
	}
	texts := []string{o.ID, o.Protocol, o.Hostname, o.MAC, o.Evidence.Note, o.Evidence.Vantage, o.Evidence.ScopeDigest}
	switch o.Kind {
	case KindHost:
		if o.Port != 0 || o.Host == "" {
			return errors.New("observation: a host observation needs a host state and no port")
		}
	case KindService, KindWeb:
		if o.Port == 0 || o.State == "" || (o.Protocol != "tcp" && o.Protocol != "udp") {
			return errors.New("observation: a service observation needs a port, a protocol and a state")
		}
		if o.Kind == KindWeb && o.Web == nil {
			return errors.New("observation: a web observation needs web evidence")
		}
	default:
		return fmt.Errorf("observation: unknown kind %q", o.Kind)
	}
	if s := o.Service; s != nil {
		texts = append(texts, s.Name, s.Product, s.Version, s.Basis)
	}
	if w := o.Web; w != nil {
		if w.Scheme != "http" && w.Scheme != "https" {
			return errors.New("observation: web evidence has an unsupported scheme")
		}
		if len(w.Headers) > MaxHeaders || len(w.Technologies) > MaxHeaders {
			return errors.New("observation: too many web fields")
		}
		texts = append(texts, w.Title, w.RedirectTo)
		texts = append(texts, w.Technologies...)
		for k, v := range w.Headers {
			texts = append(texts, k, v)
		}
		if c := w.Certificate; c != nil {
			if len(c.Names) > MaxCertNames {
				return errors.New("observation: too many certificate names")
			}
			if !storable(c.NotBefore) || !storable(c.NotAfter) {
				return errors.New("observation: the certificate's dates cannot be recorded")
			}
			texts = append(texts, c.Subject, c.Issuer, c.ValidationDetail, c.Fingerprint, c.TLSVersion)
			texts = append(texts, c.Names...)
		}
	}
	for _, s := range texts {
		if !textOK(s) {
			return errors.New("observation: a text field is too long or has control characters")
		}
	}
	return nil
}

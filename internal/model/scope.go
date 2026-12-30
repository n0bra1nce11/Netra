// Package model holds the typed records shared by every part of Netra. It has
// no dependencies on other Netra packages.
package model

import (
	"net/netip"
	"slices"
	"time"
)

// SchemaVersion is the version of every JSON document Netra writes.
const SchemaVersion = 1

// Interface is a local network interface as the operating system reports it.
type Interface struct {
	Name     string         `json:"name"`
	Index    int            `json:"index"`
	Kind     InterfaceKind  `json:"kind"`
	MAC      string         `json:"mac,omitempty"`
	Up       bool           `json:"up"`
	Prefixes []netip.Prefix `json:"prefixes"`
	// HasIPv6 is shown so that the user knows about addresses Netra does not
	// scan. Active discovery is IPv4 only.
	HasIPv6 bool `json:"has_ipv6"`
	// Scannable is false for interfaces Netra refuses; Reason says why.
	Scannable bool   `json:"scannable"`
	Reason    string `json:"reason,omitempty"`
}

// InterfaceKind is what the operating system says an interface is.
type InterfaceKind string

// Interface kinds.
const (
	KindEthernet InterfaceKind = "ethernet"
	KindWiFi     InterfaceKind = "wifi"
	KindVirtual  InterfaceKind = "virtual"
	KindLoopback InterfaceKind = "loopback"
	KindTunnel   InterfaceKind = "tunnel"
	KindUnknown  InterfaceKind = "unknown"
)

// NetworkIdentity is the set of local facts that tell one network from
// another. A network name such as an SSID is deliberately not part of it.
type NetworkIdentity struct {
	Interface      string `json:"interface"`
	InterfaceIndex int    `json:"interface_index"`
	InterfaceMAC   string `json:"interface_mac,omitempty"`
	Prefix         string `json:"prefix"`
	Gateway        string `json:"gateway,omitempty"`
	GatewayMAC     string `json:"gateway_mac,omitempty"`
}

// RouteContext is the kernel's answer to "how would this address be reached".
type RouteContext struct {
	Target    netip.Addr `json:"target"`
	Interface string     `json:"interface"`
	Source    netip.Addr `json:"source"`
	Gateway   netip.Addr `json:"gateway,omitzero"`
	// Local marks an address of this computer; traffic to it stays here.
	Local bool `json:"local"`
}

// Direct reports whether the target is on the local link.
func (r RouteContext) Direct() bool { return !r.Gateway.IsValid() }

// Neighbor is an existing entry of the kernel's neighbour table. It is
// evidence of an earlier exchange, not of current presence.
type Neighbor struct {
	Address   netip.Addr `json:"address"`
	MAC       string     `json:"mac,omitempty"`
	Interface string     `json:"interface"`
	State     string     `json:"state"`
	Stale     bool       `json:"stale"`
}

// HostMapping is a host name the user supplied for an approved address. Netra
// never resolves names itself.
type HostMapping struct {
	Name    string     `json:"name"`
	Address netip.Addr `json:"address"`
}

// Scope is what the user asks to have scanned.
type Scope struct {
	Name       string        `json:"name,omitempty"`
	Interface  string        `json:"interface"`
	Targets    []string      `json:"targets"`
	Exclusions []string      `json:"exclusions,omitempty"`
	Hostnames  []HostMapping `json:"hostnames,omitempty"`
	// AllowRouted must be set for targets behind a gateway.
	AllowRouted bool `json:"allow_routed"`
}

// Method is a way of obtaining evidence.
type Method string

// Methods. The first four are what an approval can permit.
const (
	MethodTCPConnect Method = "tcp-connect"
	MethodGreeting   Method = "greeting"
	MethodHTTP       Method = "http"
	MethodTLS        Method = "tls"
	MethodNeighbor   Method = "neighbor-table"
	MethodImport     Method = "import"
)

// ActiveMethods are the methods that send traffic to a target.
var ActiveMethods = []Method{MethodTCPConnect, MethodGreeting, MethodHTTP, MethodTLS}

// Budget bounds the work of a run.
type Budget struct {
	MaxAddresses      int           `json:"max_addresses"`
	MaxConcurrent     int           `json:"max_concurrent"`
	AttemptsPerSecond int           `json:"attempts_per_second"`
	ConnectTimeout    time.Duration `json:"connect_timeout_ns"`
	ProbeTimeout      time.Duration `json:"probe_timeout_ns"`
	RunTimeout        time.Duration `json:"run_timeout_ns"`
}

// Profile is a named choice of ports, methods and limits.
type Profile struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Ports       []uint16 `json:"ports"`
	Methods     []Method `json:"methods"`
	Budget      Budget   `json:"budget"`
}

// PlannedTarget is one approved address and the route it was approved with.
type PlannedTarget struct {
	Address netip.Addr `json:"address"`
	Gateway netip.Addr `json:"gateway,omitzero"`
	Local   bool       `json:"local,omitempty"`
}

// Excluded is an address left out of a plan.
type Excluded struct {
	Address string `json:"address"`
	Reason  string `json:"reason"`
}

// Estimate is arithmetic on the plan. It is not a measurement.
type Estimate struct {
	ConnectAttempts int `json:"connect_attempts"`
	// MaxProbeAttempts is the most follow-up connections the plan could need,
	// reached only if every port were open.
	MaxProbeAttempts int `json:"max_probe_attempts"`
	Retries          int `json:"retries"`
	AdapterAttempts  int `json:"adapter_attempts"`
	// MinimumDuration is the lower bound the attempt rate sets for the connect
	// attempts alone.
	MinimumDuration time.Duration `json:"minimum_duration_ns"`
	// LikelyTruncated is set when the run would not fit its time limit.
	LikelyTruncated bool `json:"likely_truncated"`
}

// Plan is a normalised scope: exact addresses, exact ports, exact methods.
type Plan struct {
	SchemaVersion int             `json:"schema_version"`
	Name          string          `json:"name,omitempty"`
	Network       NetworkIdentity `json:"network"`
	NetworkID     string          `json:"network_id"`
	Source        netip.Addr      `json:"source"`
	Routed        bool            `json:"routed"`
	Targets       []PlannedTarget `json:"targets"`
	Excluded      []Excluded      `json:"excluded,omitempty"`
	Hostnames     []HostMapping   `json:"hostnames,omitempty"`
	Profile       string          `json:"profile"`
	Ports         []uint16        `json:"ports"`
	Methods       []Method        `json:"methods"`
	Budget        Budget          `json:"budget"`
	Estimate      Estimate        `json:"estimate"`
	Warnings      []string        `json:"warnings,omitempty"`
	Digest        string          `json:"digest"`
}

// Clone returns a copy that shares no memory with p.
func (p Plan) Clone() Plan {
	p.Targets = slices.Clone(p.Targets)
	p.Excluded = slices.Clone(p.Excluded)
	p.Hostnames = slices.Clone(p.Hostnames)
	p.Ports = slices.Clone(p.Ports)
	p.Methods = slices.Clone(p.Methods)
	p.Warnings = slices.Clone(p.Warnings)
	return p
}

// Allows reports whether the plan includes a method.
func (p Plan) Allows(m Method) bool { return slices.Contains(p.Methods, m) }

// Acknowledgement is the user's statement that they may scan the plan. Netra
// records it; it cannot check it.
type Acknowledgement struct {
	Authorized bool          `json:"authorized"`
	By         string        `json:"by,omitempty"`
	Reference  string        `json:"reference,omitempty"`
	ValidFor   time.Duration `json:"valid_for_ns"`
}

// Approval binds an acknowledgement to one plan for a limited time.
type Approval struct {
	ID         string          `json:"id"`
	Plan       Plan            `json:"plan"`
	Ack        Acknowledgement `json:"acknowledgement"`
	ApprovedAt time.Time       `json:"approved_at"`
	ExpiresAt  time.Time       `json:"expires_at"`
	Digest     string          `json:"digest"`
	Revoked    bool            `json:"revoked"`
}

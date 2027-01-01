package model

import "time"

// ChangeKind classifies a difference between two runs.
type ChangeKind string

// Change kinds. There is no "removed": a scan cannot show a removal.
const (
	ChangeNew         ChangeKind = "new"                // tested before without an open answer, open now
	ChangeFirstTested ChangeKind = "first-tested"       // open now, not tested before
	ChangeChanged     ChangeKind = "changed"            // open in both, metadata differs
	ChangeRefused     ChangeKind = "refused"            // open before, connection refused now
	ChangeNoResponse  ChangeKind = "no-response"        // open before, no answer now
	ChangeUnknown     ChangeKind = "unknown"            // open before, not tested now
	ChangeIdentity    ChangeKind = "identity-uncertain" // another device may hold the address
)

// Change is one difference between two runs.
type Change struct {
	ID           string     `json:"id"`
	Kind         ChangeKind `json:"kind"`
	Subject      string     `json:"subject"` // host, service or web
	NetworkID    string     `json:"network_id"`
	Address      string     `json:"address"`
	Port         uint16     `json:"port,omitempty"`
	Hostname     string     `json:"hostname,omitempty"`
	Before       string     `json:"before,omitempty"`
	After        string     `json:"after,omitempty"`
	Detail       string     `json:"detail"`
	BeforeRunID  string     `json:"before_run_id"`
	AfterRunID   string     `json:"after_run_id"`
	DetectedAt   time.Time  `json:"detected_at"`
	Acknowledged bool       `json:"acknowledged"`
}

// FindingLevel says how much attention an observation deserves. It is not a
// vulnerability rating.
type FindingLevel string

// Finding levels.
const (
	LevelInfo      FindingLevel = "info"
	LevelReview    FindingLevel = "review"
	LevelAttention FindingLevel = "attention"
)

// Finding is the result of one rule applied to evidence.
type Finding struct {
	ID             string       `json:"id"` // the same for the same rule and subject
	Rule           string       `json:"rule"`
	RuleRevision   int          `json:"rule_revision"`
	Level          FindingLevel `json:"level"`
	Title          string       `json:"title"`
	NetworkID      string       `json:"network_id"`
	DeviceID       string       `json:"device_id,omitempty"` // who held the address
	Address        string       `json:"address"`
	Port           uint16       `json:"port,omitempty"`
	Hostname       string       `json:"hostname,omitempty"`
	RunID          string       `json:"run_id"`
	EvidenceIDs    []string     `json:"evidence_ids"`
	Evidence       string       `json:"evidence"`
	Confidence     Confidence   `json:"confidence"`
	ObservedAt     time.Time    `json:"observed_at"`
	Applicability  string       `json:"applicability"`
	Limitation     string       `json:"limitation"`
	Recommendation string       `json:"recommendation"`
	Acknowledged   bool         `json:"acknowledged"`
	Occurrences    int          `json:"occurrences"`
	// Stale is set when a later run looked at the subject again and the
	// finding no longer applied.
	Stale bool `json:"stale,omitempty"`
}

// Summary counts what is current, in one place or in all: open services by name, the
// most common first, and findings that still hold by level.
type Summary struct {
	SchemaVersion int                  `json:"schema_version"`
	Services      []NameCount          `json:"services"`
	Levels        map[FindingLevel]int `json:"levels"`
	// New is what the latest scan of each network found for the first time.
	// Networks scanned once do not count.
	New struct {
		Devices   int `json:"devices"`
		Services  int `json:"services"`
		Endpoints int `json:"endpoints"`
	} `json:"new"`
	Attention int `json:"attention"` // findings of the highest level not seen yet
	Unnamed   int `json:"unnamed"`   // devices without a label
}

// NameCount is a name and how often it occurs. The name is empty for services
// that were not identified.
type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Report is an export of selected runs.
type Report struct {
	SchemaVersion int            `json:"schema_version"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Generator     string         `json:"generator"`
	Minimized     bool           `json:"minimized"`
	Runs          []Run          `json:"runs"`
	Observations  []ReportedFact `json:"observations"`
	Findings      []Finding      `json:"findings"`
	Changes       []Change       `json:"changes"`
	Applications  []Application  `json:"applications,omitempty"`
	Limitations   []string       `json:"limitations"`
}

// ReportedFact is an observation with the run it belongs to.
type ReportedFact struct {
	RunID string `json:"run_id"`
	Observation
}

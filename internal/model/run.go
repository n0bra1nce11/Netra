package model

import (
	"slices"
	"time"
)

// TargetCoverage lists what was learnt about each planned port of an address.
type TargetCoverage struct {
	Address    string    `json:"address"`
	Host       HostState `json:"host_state"`
	Open       []uint16  `json:"open,omitempty"`
	Closed     []uint16  `json:"closed,omitempty"`
	NoResponse []uint16  `json:"no_response,omitempty"`
	Errors     []uint16  `json:"errors,omitempty"`
	Untested   []uint16  `json:"untested,omitempty"`
	// Unidentified lists open ports whose service was still being looked at
	// when the run ended.
	Unidentified []uint16 `json:"unidentified,omitempty"`
}

// Coverage says what a run tested, so that silence is never read as absence.
type Coverage struct {
	NetworkID    string           `json:"network_id"`
	Interface    string           `json:"interface"`
	Vantage      string           `json:"vantage"`
	ScopeDigest  string           `json:"scope_digest"`
	Methods      []Method         `json:"methods"`
	Ports        []uint16         `json:"ports"`
	Hostnames    []HostMapping    `json:"hostnames,omitempty"`
	Planned      int              `json:"planned"`
	Attempted    int              `json:"attempted"`
	Connections  int              `json:"connections"`
	Unidentified int              `json:"unidentified"`
	Truncated    bool             `json:"truncated"`
	Reason       string           `json:"reason,omitempty"`
	Targets      []TargetCoverage `json:"targets"`
}

// Complete reports whether every planned attempt was made and finished.
func (c Coverage) Complete() bool { return !c.Truncated && c.Attempted == c.Planned }

// Target returns the coverage of one address.
func (c Coverage) Target(addr string) (TargetCoverage, bool) {
	for _, t := range c.Targets {
		if t.Address == addr {
			return t, true
		}
	}
	return TargetCoverage{}, false
}

// State returns what the run showed about one port.
func (c Coverage) State(addr string, port uint16) PortState {
	t, ok := c.Target(addr)
	switch {
	case !ok:
		return PortUntested
	case slices.Contains(t.Open, port):
		return PortOpen
	case slices.Contains(t.Closed, port):
		return PortClosed
	case slices.Contains(t.NoResponse, port):
		return PortNoResponse
	case slices.Contains(t.Errors, port):
		return PortError
	}
	return PortUntested
}

// Tested reports whether the run got a result for a port, whatever it was.
func (c Coverage) Tested(addr string, port uint16) bool {
	s := c.State(addr, port)
	return s.Conclusive() || s == PortNoResponse
}

// Asked reports whether the run asked an open port for a web page with the
// given scheme and host name.
func (c Coverage) Asked(scheme, addr, hostname string, port uint16) bool {
	t, ok := c.Target(addr)
	if !ok || !slices.Contains(t.Open, port) || slices.Contains(t.Unidentified, port) || !slices.Contains(c.Methods, MethodHTTP) {
		return false
	}
	if scheme == "https" && !slices.Contains(c.Methods, MethodTLS) {
		return false
	}
	return hostname == "" || slices.ContainsFunc(c.Hostnames, func(h HostMapping) bool { return h.Name == hostname && h.Address.String() == addr })
}

// Covers reports whether a complete run asked everything other asked.
func (c Coverage) Covers(other Coverage) bool {
	if !c.Complete() || !c.CanCompare(other) {
		return false
	}
	has := map[string]bool{}
	for _, t := range c.Targets {
		has[t.Address] = true
	}
	return !slices.ContainsFunc(other.Targets, func(t TargetCoverage) bool { return !has[t.Address] }) &&
		!slices.ContainsFunc(other.Ports, func(p uint16) bool { return !slices.Contains(c.Ports, p) }) &&
		!slices.ContainsFunc(other.Methods, func(m Method) bool { return !slices.Contains(c.Methods, m) }) &&
		!slices.ContainsFunc(other.Hostnames, func(h HostMapping) bool { return !slices.Contains(c.Hostnames, h) })
}

// CanCompare reports whether differences between two runs can mean anything:
// the same network, the same interface, a common method and a common target.
// What each run did not test is still unknown port by port.
func (c Coverage) CanCompare(other Coverage) bool {
	if c.NetworkID == "" || c.NetworkID != other.NetworkID || c.Interface != other.Interface {
		return false
	}
	if !slices.ContainsFunc(c.Methods, func(m Method) bool { return slices.Contains(other.Methods, m) }) {
		return false
	}
	return slices.ContainsFunc(c.Targets, func(t TargetCoverage) bool { _, ok := other.Target(t.Address); return ok })
}

// JobState is the state of a run or job.
type JobState string

// Job states.
const (
	JobQueued    JobState = "queued"
	JobRunning   JobState = "running"
	JobCompleted JobState = "completed"
	JobPartial   JobState = "partial"
	JobCancelled JobState = "cancelled"
	JobFailed    JobState = "failed"
)

// Done reports whether the state is final.
func (s JobState) Done() bool { return s != JobQueued && s != JobRunning }

// Run is one scan or import.
type Run struct {
	SchemaVersion int       `json:"schema_version"`
	ID            string    `json:"id"`
	Source        Source    `json:"source"`
	State         JobState  `json:"state"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
	NetworkID     string    `json:"network_id"`
	// Network is what the network looked like from here.
	Network      NetworkIdentity `json:"network"`
	ScopeName    string          `json:"scope_name,omitempty"`
	Profile      string          `json:"profile,omitempty"`
	ApprovalID   string          `json:"approval_id,omitempty"`
	ScheduleID   string          `json:"schedule_id,omitempty"`
	Error        string          `json:"error,omitempty"`
	Observations int             `json:"observations"`
	// ComparedWith is the run the recorded changes start from. It is empty if
	// there was no comparable run, and then no change could be noticed.
	ComparedWith string   `json:"compared_with,omitempty"`
	Coverage     Coverage `json:"coverage"`
}

// Job is work owned by the running process.
type Job struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	State      JobState  `json:"state"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	Planned    int       `json:"planned"`
	Attempted  int       `json:"attempted"`
	Found      int       `json:"found"`
	RunID      string    `json:"run_id,omitempty"`
	ScheduleID string    `json:"schedule_id,omitempty"`
	ApprovalID string    `json:"approval_id,omitempty"`
	NetworkID  string    `json:"network_id,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// ScheduleState is the state of a schedule.
type ScheduleState string

// Schedule states.
const (
	ScheduleDisabled ScheduleState = "disabled"
	ScheduleEnabled  ScheduleState = "enabled"
	SchedulePaused   ScheduleState = "paused" // needs a new approval
)

// Schedule repeats an approved scan while monitoring runs.
type Schedule struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	ApprovalID string        `json:"approval_id"`
	Interval   time.Duration `json:"interval_ns"`
	State      ScheduleState `json:"state"`
	Reason     string        `json:"reason,omitempty"`
	CreatedAt  time.Time     `json:"created_at"`
	LastRunAt  time.Time     `json:"last_run_at,omitzero"`
	LastRunID  string        `json:"last_run_id,omitempty"`
	LastResult string        `json:"last_result,omitempty"`
	NextRunAt  time.Time     `json:"next_run_at,omitzero"`
	Missed     int           `json:"missed"`
}

// ScheduleEvent is one line of a schedule's history.
type ScheduleEvent struct {
	ScheduleID string    `json:"schedule_id"`
	At         time.Time `json:"at"`
	Event      string    `json:"event"`
	Detail     string    `json:"detail,omitempty"`
}

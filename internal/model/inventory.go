package model

import "time"

// Device is an address holder as far as it can be told apart. Its ID does not
// depend on its address.
type Device struct {
	ID        string `json:"id"`
	NetworkID string `json:"network_id"`
	Address   string `json:"address"`
	MAC       string `json:"mac,omitempty"`
	// RandomizedMAC marks a locally administered address, which many systems
	// change from network to network.
	RandomizedMAC bool      `json:"randomized_mac,omitempty"`
	Label         string    `json:"label,omitempty"`
	Reviewed      bool      `json:"reviewed"`
	State         HostState `json:"state"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	LastChecked   time.Time `json:"last_checked"`
	// Uncertain is set when it cannot be shown that this is the device seen
	// at the address before; IdentityNote says why.
	Uncertain    bool   `json:"uncertain,omitempty"`
	IdentityNote string `json:"identity_note,omitempty"`
	// PossiblyDevice points at a record that may be the same device. Records
	// are never merged on this basis.
	PossiblyDevice string `json:"possibly_device,omitempty"`
	// Superseded is set when another device has since answered at the address.
	Superseded bool `json:"superseded,omitempty"`
}

// Service is a port observed on a device.
type Service struct {
	ID          string      `json:"id"`
	NetworkID   string      `json:"network_id"`
	DeviceID    string      `json:"device_id"`
	Address     string      `json:"address"`
	Port        uint16      `json:"port"`
	Protocol    string      `json:"protocol"`
	State       PortState   `json:"state"`
	Hint        ServiceHint `json:"hint"`
	Reviewed    bool        `json:"reviewed"`
	FirstSeen   time.Time   `json:"first_seen"`
	LastSeen    time.Time   `json:"last_seen"`
	LastChecked time.Time   `json:"last_checked"`
	LastRunID   string      `json:"last_run_id"`
}

// Endpoint is a web root: scheme, address, port and, when approved, a name.
type Endpoint struct {
	ID          string      `json:"id"`
	NetworkID   string      `json:"network_id"`
	DeviceID    string      `json:"device_id,omitempty"`
	Scheme      string      `json:"scheme"`
	Address     string      `json:"address"`
	Hostname    string      `json:"hostname,omitempty"`
	Port        uint16      `json:"port"`
	URL         string      `json:"url"`
	State       PortState   `json:"state"`
	Web         WebEvidence `json:"web"`
	FirstSeen   time.Time   `json:"first_seen"`
	LastSeen    time.Time   `json:"last_seen"`
	LastChecked time.Time   `json:"last_checked"`
	LastRunID   string      `json:"last_run_id"`
}

// Application is a user-managed record. Everything in it is the user's
// statement; nothing in it is an observation.
type Application struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Owner       string            `json:"owner,omitempty"`
	Team        string            `json:"team,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Bookmarked  bool              `json:"bookmarked"`
	Links       []ApplicationLink `json:"links"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// ApplicationLink ties an endpoint to an application in one environment.
type ApplicationLink struct {
	EndpointID  string    `json:"endpoint_id"`
	Environment string    `json:"environment,omitempty"`
	ConfirmedAt time.Time `json:"confirmed_at"`
	// NeedsConfirmation is set when another device has answered at the
	// endpoint's address since the user made the link.
	NeedsConfirmation bool `json:"needs_confirmation,omitempty"`
}

// Annotation is one entry of the history of user statements.
type Annotation struct {
	At      time.Time `json:"at"`
	Subject string    `json:"subject"`
	Action  string    `json:"action"`
	Detail  string    `json:"detail,omitempty"`
}

// LinkSuggestion says why endpoints may belong together. The user decides.
type LinkSuggestion struct {
	EndpointIDs []string   `json:"endpoint_ids"`
	Reason      string     `json:"reason"`
	Confidence  Confidence `json:"confidence"`
}

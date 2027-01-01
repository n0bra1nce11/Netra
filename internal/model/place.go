package model

import "time"

// Place is a site the user names, such as an office. It holds the networks
// scanned there, and keeps their records apart from those of other places.
type Place struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Networks     []PlaceNetwork `json:"networks"`
	Imports      []string       `json:"imports,omitempty"` // runs imported into it
	Devices      int            `json:"devices"`
	OpenChanges  int            `json:"open_changes"`
	OpenFindings int            `json:"open_findings"`
	Paused       int            `json:"schedules_paused"`
	LastRunAt    time.Time      `json:"last_run_at,omitzero"`
	// Connected says that this computer is on one of its networks now.
	Connected bool `json:"connected"`
}

// PlaceNetwork is a network of a place.
type PlaceNetwork struct {
	ID        string          `json:"id"`
	Name      string          `json:"name,omitempty"` // the user's
	Identity  NetworkIdentity `json:"identity"`
	LastRunAt time.Time       `json:"last_run_at,omitzero"`
}

// PlaceChoice says where a network belongs: to a place there is, or to a new
// one of this name.
type PlaceChoice struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// Here is a network this computer is on. The ID is empty while the gateway is
// not identified, because the network cannot be told from others like it.
type Here struct {
	NetworkID string          `json:"network_id,omitempty"`
	PlaceID   string          `json:"place_id,omitempty"`
	Identity  NetworkIdentity `json:"identity"`
}

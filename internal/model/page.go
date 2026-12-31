package model

// Page sizes.
const (
	DefaultPage = 100
	MaxPage     = 500
)

// Query selects a page of records.
type Query struct {
	Search    string
	NetworkID string
	RunID     string
	PlaceID   string
	Limit     int
	Offset    int
}

// Normalize applies the page limits.
func (q Query) Normalize() Query {
	if q.Limit <= 0 {
		q.Limit = DefaultPage
	}
	q.Limit = min(q.Limit, MaxPage)
	q.Offset = max(q.Offset, 0)
	if len(q.Search) > 200 {
		q.Search = q.Search[:200]
	}
	return q
}

// Page is part of a list, with the size of the whole.
type Page[T any] struct {
	SchemaVersion int `json:"schema_version"`
	Items         []T `json:"items"`
	Total         int `json:"total"`
	Limit         int `json:"limit"`
	Offset        int `json:"offset"`
}

// RedactionMark replaces removed text in stored metadata.
const RedactionMark = "[redacted]"

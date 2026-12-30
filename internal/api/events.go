package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// heartbeat is how often a stream sends the status and checks its session.
var heartbeat = 10 * time.Second

// events streams the state of the process. The browser reads it with fetch,
// which can send the key as a header, so no credential is in an address.
// Reading is all a stream does: when it ends, nothing else does.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	select {
	case s.streams <- struct{}{}:
		defer func() { <-s.streams }()
	default:
		fail(w, http.StatusServiceUnavailable, "busy", "Too many open dashboards.")
		return
	}
	<-s.slots // a stream is not a short request; it has its own limit
	defer func() { s.slots <- struct{}{} }()
	c := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	changed, stop := s.app.JobsChanged()
	defer stop()
	t := time.NewTicker(heartbeat)
	defer t.Stop()
	for {
		st, err := s.app.Status(r.Context())
		if err != nil {
			return
		}
		b, err := json.Marshal(st)
		if err != nil {
			return
		}
		if c.SetWriteDeadline(time.Now().Add(15*time.Second)) != nil {
			return
		}
		if _, err := fmt.Fprintf(w, "event: status\ndata: %s\n\n", b); err != nil || c.Flush() != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-s.quit.Done():
			return
		case <-t.C:
			if !s.authorized(r, s.auth.Alive) {
				return
			}
		case <-changed:
			// Progress comes with every attempt; four times a second is
			// enough to look at.
			select {
			case <-time.After(250 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			if !s.authorized(r, s.auth.Alive) {
				return
			}
		}
	}
}

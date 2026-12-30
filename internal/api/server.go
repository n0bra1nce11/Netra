// Package api serves the dashboard and its data to the user's own browser,
// on the loopback address only. It decides who may ask; package app does the
// work.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/auth"
	"github.com/n0bra1nce11/Netra/internal/compare"
	"github.com/n0bra1nce11/Netra/internal/jobs"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
	"github.com/n0bra1nce11/Netra/internal/storage"
)

const (
	cookiePrefix = "netra_session_"
	keyHeader    = "X-Netra-Key"
	maxBody      = 64 << 10
	maxImport    = 33 << 20 // the importer applies its own, exact limit
	maxInFlight  = 32
	maxStreams   = 8
)

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Options configure a Server.
type Options struct {
	Addr   string    // 127.0.0.1 and a port
	Assets fs.FS     // the built dashboard
	Log    io.Writer // internal errors, without request data; may be nil
}

type route struct {
	pattern string
	status  int // on success
	h       func(*http.Request) (any, error)
	raw     http.HandlerFunc // instead of h
	open    bool             // needs no session
	xml     bool             // takes a file instead of JSON
}

// Server is the handler of the local dashboard.
type Server struct {
	app     *app.App
	auth    *auth.Manager
	opts    Options
	routes  []route
	mux     *http.ServeMux
	slots   chan struct{}
	streams chan struct{}
	log     *log.Logger
	quit    context.Context
	close   context.CancelFunc
}

// New returns a server for one exact loopback address.
func New(a *app.App, o Options) (*Server, error) {
	ap, err := netip.ParseAddrPort(o.Addr)
	if err != nil || ap.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || ap.Port() == 0 {
		return nil, fmt.Errorf("the dashboard can only use 127.0.0.1 and a port, not %q", o.Addr)
	}
	o.Addr = ap.String()
	if o.Log == nil {
		o.Log = io.Discard
	}
	s := &Server{app: a, auth: auth.New(time.Now), opts: o, mux: http.NewServeMux(), slots: make(chan struct{}, maxInFlight), streams: make(chan struct{}, maxStreams),
		log: log.New(o.Log, "netra: ", log.LstdFlags)}
	s.quit, s.close = context.WithCancel(context.Background())
	s.routes = s.table()
	for _, r := range s.routes {
		s.mux.HandleFunc(r.pattern, s.serve(r))
	}
	return s, nil
}

// Issue returns a new launch token.
func (s *Server) Issue() string { return s.auth.Issue() }

// Close ends the event streams, which would otherwise hold up a shutdown.
func (s *Server) Close() { s.close() }

// HTTPServer returns a server with limits on slow and large requests.
func (s *Server) HTTPServer() *http.Server {
	return &http.Server{Addr: s.opts.Addr, Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
}

// ServeHTTP refuses whatever does not come from the dashboard itself before
// anything looks at the request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Cache-Control", "no-store")
	if r.Host != s.opts.Addr { // a rebound host name ends here
		fail(w, http.StatusMisdirectedRequest, "host", "Open the dashboard with: netra open")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		s.asset(w, r)
		return
	}
	origin := r.Header.Get("Origin")
	site := r.Header.Get("Sec-Fetch-Site")
	reads := r.Method == http.MethodGet || r.Method == http.MethodHead
	if (origin != "" || !reads) && origin != "http://"+s.opts.Addr || site != "" && site != "same-origin" {
		fail(w, http.StatusForbidden, "origin", "This request did not come from the dashboard.")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		fail(w, http.StatusServiceUnavailable, "busy", "Too many requests at once.")
		return
	}
	s.mux.ServeHTTP(w, r)
}

// cookieName names the cookie that belongs to a key, so that dashboards opened
// one after the other in a browser do not end each other's sessions. The name
// says nothing about the key, which is random.
func cookieName(key string) string {
	h := sha256.Sum256([]byte(key))
	return cookiePrefix + hex.EncodeToString(h[:8])
}

func (s *Server) authorized(r *http.Request, valid func(cookie, key string) bool) bool {
	key := r.Header.Get(keyHeader)
	c, err := r.Cookie(cookieName(key))
	return err == nil && valid(c.Value, key)
}

func (s *Server) serve(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !rt.open && !s.authorized(r, s.auth.Validate) {
			fail(w, http.StatusUnauthorized, "session", "There is no valid session. Run: netra open")
			return
		}
		limit := int64(maxBody)
		want := "application/json"
		if rt.xml {
			limit, want = maxImport, "application/xml"
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if r.Method == http.MethodPost || r.Method == http.MethodPut {
			if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != want {
				fail(w, http.StatusUnsupportedMediaType, "type", "The request must be "+want+".")
				return
			}
		}
		if rt.raw != nil {
			rt.raw(w, r)
			return
		}
		v, err := rt.h(r)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		if rt.status == http.StatusNoContent {
			w.WriteHeader(rt.status)
			return
		}
		b, err := json.Marshal(v)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rt.status)
		_, _ = w.Write(b) // the browser went away
	}
}

type problem struct {
	SchemaVersion int    `json:"schema_version"`
	Code          string `json:"code"`
	Error         string `json:"error"`
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem{model.SchemaVersion, code, msg})
}

// failure maps errors to responses. What is not expected is logged here and
// not described to the browser.
func (s *Server) failure(w http.ResponseWriter, r *http.Request, err error) {
	var in *app.InputError
	var large *http.MaxBytesError
	status, code := http.StatusInternalServerError, "internal"
	switch {
	case errors.As(err, &large):
		status, code = http.StatusRequestEntityTooLarge, "size"
	case errors.As(err, &in):
		status, code = http.StatusBadRequest, "input"
	case errors.Is(err, policy.ErrUnconfirmed):
		status, code = http.StatusForbidden, "unconfirmed"
	case errors.Is(err, policy.ErrDenied):
		status, code = http.StatusForbidden, "denied"
	case errors.Is(err, auth.ErrInvalid):
		status, code = http.StatusUnauthorized, "session"
	case errors.Is(err, storage.ErrNotFound), errors.Is(err, jobs.ErrUnknown):
		status, code = http.StatusNotFound, "absent"
	case errors.Is(err, jobs.ErrBusy):
		status, code = http.StatusTooManyRequests, "busy"
	case errors.Is(err, app.ErrOwned), errors.Is(err, jobs.ErrDone), errors.Is(err, compare.ErrIncomparable), errors.Is(err, storage.ErrBaseline):
		status, code = http.StatusConflict, "conflict"
	case errors.Is(err, storage.ErrFull):
		status, code = http.StatusInsufficientStorage, "full"
	case errors.Is(err, context.Canceled):
		return // nobody is listening
	}
	msg := sanitize.Terminal(err.Error())
	if status == http.StatusInternalServerError {
		t, _ := sanitize.Text(msg)
		s.log.Printf("%s: %s", r.Pattern, t)
		msg = "Netra could not do this. The process's log says why."
	}
	fail(w, status, code, msg)
}

// decode reads one JSON document without surplus fields.
func decode(r *http.Request, v any) error {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return app.Inputf("the request is not valid")
	}
	if _, err := d.Token(); err != io.EOF {
		return app.Inputf("the request has more than one document")
	}
	return nil
}

const unbuilt = `<!DOCTYPE html><html lang="en"><title>Netra</title><p>The dashboard was not built into this copy of Netra. Run <code>make web build</code>, or use the command line.</p></html>`

func (s *Server) asset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail(w, http.StatusMethodNotAllowed, "method", "Not allowed.")
		return
	}
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	var b []byte
	err := fs.ErrNotExist
	if s.opts.Assets != nil && name != "README" {
		b, err = fs.ReadFile(s.opts.Assets, name)
	}
	if err != nil && name == "index.html" {
		b, err = []byte(unbuilt), nil
	}
	if err != nil {
		fail(w, http.StatusNotFound, "absent", "There is no such page.")
		return
	}
	t := mime.TypeByExtension(path.Ext(name))
	switch path.Ext(name) { // not left to the system's tables
	case ".html":
		t = "text/html; charset=utf-8"
	case ".js":
		t = "text/javascript; charset=utf-8"
	case ".css":
		t = "text/css; charset=utf-8"
	case ".svg":
		t = "image/svg+xml"
	}
	w.Header().Set("Content-Type", t)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
}

// Listen opens the server's address.
func (s *Server) Listen() (net.Listener, error) {
	l, err := net.Listen("tcp4", s.opts.Addr)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be used, perhaps because another program uses it: %w", s.opts.Addr, err)
	}
	return l, nil
}

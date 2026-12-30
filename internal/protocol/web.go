package protocol

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
	"github.com/n0bra1nce11/Netra/internal/transport"
)

// Limits of one web probe.
const (
	MaxBody    = 64 << 10 // of the body, before and after decompression
	maxHeaders = 32 << 10
	maxWire    = maxHeaders + MaxBody + 16<<10 // everything, chunk framing included
)

// Prober identifies services over a guarded transport.
type Prober struct{ g *transport.Guarded }

// New returns a prober.
func New(g *transport.Guarded) *Prober { return &Prober{g: g} }

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err) // documented never to happen
	}
	return hex.EncodeToString(b)
}

// NewObservation fills in the provenance of an observation made now.
func NewObservation(a model.Approval, kind model.ObservationKind, target netip.Addr, port uint16, m model.Method, c model.Confidence) model.Observation {
	o := model.Observation{ID: newID(), Kind: kind, Address: target.String(), Port: port,
		Evidence: model.Evidence{Method: m, Source: model.SourceNative, ObservedAt: time.Now().UTC(), ScopeDigest: a.Plan.Digest,
			Vantage: Vantage(a), Confidence: c}}
	if port != 0 {
		o.Protocol, o.State = "tcp", model.PortOpen
	}
	return o
}

// Vantage describes where this computer looked from.
func Vantage(a model.Approval) string {
	return a.Plan.Source.String() + " via " + a.Plan.Network.Interface
}

// Inspect identifies the service behind an open connection and closes it. The
// first observation is always the service itself. An error next to
// observations means that identification could not be finished.
func (p *Prober) Inspect(ctx context.Context, a model.Approval, target netip.AddrPort, c net.Conn) ([]model.Observation, error) {
	svc := NewObservation(a, model.KindService, target.Addr(), target.Port(), model.MethodTCPConnect, model.ConfidenceObserved)
	// Listening comes first even if greetings are not to be reported: a
	// service that has spoken must not be sent an HTTP request. Only a usual
	// web port gets less than the whole probe time to speak up.
	wait := a.Plan.Budget.ProbeTimeout
	if n := conventional[target.Port()]; n == "http" || n == "https" {
		wait = min(wait, time.Second)
	}
	greeting := ReadGreeting(ctx, c, wait)
	c.Close()
	hint := unknown("no evidence")
	if a.Plan.Allows(model.MethodGreeting) {
		hint, _ = ClassifyGreeting(greeting)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var web []model.Observation
	var incomplete error
	if hint.Name != "" {
		svc.Evidence.Method = model.MethodGreeting
	} else if len(greeting) == 0 && !noWebProbe[target.Port()] && (a.Plan.Allows(model.MethodHTTP) || a.Plan.Allows(model.MethodTLS)) {
		names := []string{""}
		for _, h := range a.Plan.Hostnames {
			if h.Address == target.Addr() {
				names = append(names, h.Name)
			}
		}
		for _, name := range names {
			obs, err := p.WebProbe(ctx, a, target, name)
			if errors.Is(err, policy.ErrDenied) || ctx.Err() != nil {
				return nil, err
			}
			if err != nil {
				incomplete = err
				break
			}
			if len(obs) == 0 {
				break // not a web server for the address, so not for a name either
			}
			o := obs[0]
			if name == "" {
				svc.Evidence.Method = o.Evidence.Method
				hint = model.ServiceHint{Name: "tls", Confidence: model.ConfidenceObserved, Basis: "answer to a TLS handshake"}
				if o.Kind == model.KindWeb {
					hint = model.ServiceHint{Name: o.Web.Scheme, Confidence: model.ConfidenceObserved, Basis: "HTTP response"}
				}
			}
			if o.Kind == model.KindWeb {
				web = append(web, o)
			}
		}
	}
	if hint.Name == "" {
		hint = InferFromPort(target.Port())
	}
	svc.Service = &hint
	return append([]model.Observation{sanitize.Observation(svc)}, web...), incomplete
}

func tlsLikely(port uint16) bool { return port%1000 == 443 }

// WebProbe asks for the root page of a target, once per scheme that is worth
// trying. A target that does not speak HTTP yields no web observation; one
// that speaks only TLS yields a service observation.
func (p *Prober) WebProbe(ctx context.Context, a model.Approval, target netip.AddrPort, hostname string) ([]model.Observation, error) {
	if hostname != "" {
		addrs, err := p.g.ResolveApproved(ctx, a, hostname)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(addrs, target.Addr()) {
			return nil, fmt.Errorf("%w: %s is approved for another address", policy.ErrDenied, hostname)
		}
	}
	type attempt func(context.Context, model.Approval, netip.AddrPort, string) (*model.Observation, error)
	order := []attempt{p.plain, p.secure}
	if tlsLikely(target.Port()) {
		order = []attempt{p.secure, p.plain}
	}
	var fallback *model.Observation
	var local, refused error
	for _, try := range order {
		o, err := try(ctx, a, target, hostname)
		if errors.Is(err, policy.ErrDenied) {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if transport.Classify(err) == model.PortError && errors.Is(err, errConnect) {
			local = err // this computer failed, not the target
		}
		if alert := new(net.OpError); errors.As(err, &alert) && alert.Op == "remote error" { // how crypto/tls reports an alert
			refused = err
		}
		if err != nil || o == nil {
			continue
		}
		// Servers answer a plain request on a TLS port with 400, and TLS
		// without HTTP says less than a page would.
		if o.Kind == model.KindService || (o.Web.Scheme == "http" && o.Web.Status == http.StatusBadRequest) {
			if fallback == nil {
				fallback = o
			}
			continue
		}
		return []model.Observation{*o}, nil
	}
	if refused != nil && (fallback == nil || fallback.Kind == model.KindWeb) {
		// It understood the handshake and declined, so it speaks TLS, and a 400
		// was its answer to a request without encryption, not a page.
		o := NewObservation(a, model.KindService, target.Addr(), target.Port(), model.MethodTLS, model.ConfidenceObserved)
		fallback = &o
	}
	if fallback != nil {
		return []model.Observation{*fallback}, nil
	}
	return nil, local
}

var errConnect = errors.New("cannot connect")

// open dials and bounds everything that follows by the probe timeout.
func (p *Prober) open(ctx context.Context, a model.Approval, target netip.AddrPort) (net.Conn, func(), error) {
	c, err := p.g.Dial(ctx, a, target)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errConnect, err)
	}
	c.SetDeadline(time.Now().Add(a.Plan.Budget.ProbeTimeout))
	stop := context.AfterFunc(ctx, func() { c.Close() })
	return c, func() { stop(); c.Close() }, nil
}

func (p *Prober) plain(ctx context.Context, a model.Approval, target netip.AddrPort, hostname string) (*model.Observation, error) {
	if !a.Plan.Allows(model.MethodHTTP) {
		return nil, nil
	}
	c, done, err := p.open(ctx, a, target)
	if err != nil {
		return nil, err
	}
	defer done()
	w, redacted, err := page(c, target, hostname, 80)
	if err != nil {
		return nil, err
	}
	w.Scheme = "http"
	return webObservation(a, target, hostname, model.MethodHTTP, w, redacted), nil
}

func webObservation(a model.Approval, target netip.AddrPort, hostname string, m model.Method, w model.WebEvidence, redacted bool) *model.Observation {
	o := NewObservation(a, model.KindWeb, target.Addr(), target.Port(), m, model.ConfidenceObserved)
	o.Hostname, o.Web, o.Evidence.Redacted = hostname, &w, redacted
	o = sanitize.Observation(o)
	return &o
}

// page sends the one request Netra makes: GET of the root, without cookies,
// credentials or a referrer. The response is read by hand rather than with an
// http.Client, so there is no proxy, redirect or cookie handling to disable.
func page(c net.Conn, target netip.AddrPort, hostname string, defaultPort uint16) (model.WebEvidence, bool, error) {
	host := hostname
	if host == "" {
		host = target.Addr().String()
	}
	if target.Port() != defaultPort {
		host += ":" + strconv.Itoa(int(target.Port()))
	}
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Netra/1 (authorised network inventory)\r\nAccept: text/html,*/*;q=0.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", host); err != nil {
		return model.WebEvidence{}, false, err
	}
	return readPage(c)
}

var (
	titleRE     = regexp.MustCompile(`(?is)<title[^>]{0,200}>(.*?)</title`)
	generatorRE = regexp.MustCompile(`(?is)<meta\s[^>]{0,200}?name=["']?generator["']?\s[^>]{0,200}?content=["']([^"'>]{1,200})["']`)
)

// readPage extracts the allowlisted metadata of a response. The body is
// dropped when it returns.
func readPage(r io.Reader) (model.WebEvidence, bool, error) {
	var w model.WebEvidence
	br := bufio.NewReader(io.LimitReader(r, maxWire))
	var resp *http.Response
	for range 5 { // informational responses may come first
		var err error
		if resp, err = http.ReadResponse(br, &http.Request{Method: http.MethodGet}); err != nil {
			return w, false, errors.New("no valid HTTP response")
		}
		if resp.StatusCode >= 200 {
			break
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 {
		return w, false, errors.New("no final HTTP response")
	}
	w.Status = resp.StatusCode
	redacted := false
	clean := func(key, v string) string {
		if v == "" {
			return ""
		}
		s, cut := sanitize.RedactMetadata(key, v)
		redacted = redacted || cut
		return s
	}
	for _, k := range []string{"Server", "X-Powered-By", "Content-Type", "Www-Authenticate"} {
		if v := clean(k, resp.Header.Get(k)); v != "" {
			if w.Headers == nil {
				w.Headers = map[string]string{}
			}
			w.Headers[strings.ToLower(k)] = v
		}
	}
	w.RedirectTo = clean("location", resp.Header.Get("Location"))

	var src io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		z, err := gzip.NewReader(src)
		if err != nil {
			src = strings.NewReader("")
			w.Truncated = true
		} else {
			src = z
		}
	}
	// A read error leaves what came before it; the page is then marked as
	// incomplete rather than dropped.
	body, err := io.ReadAll(io.LimitReader(src, MaxBody+1))
	if len(body) > MaxBody {
		body, w.Truncated = body[:MaxBody], true
	} else if err != nil {
		w.Truncated = true
	}
	if m := titleRE.FindSubmatch(body); m != nil {
		w.Title = clean("title", html.UnescapeString(string(m[1])))
	}
	generator := ""
	if m := generatorRE.FindSubmatch(body); m != nil {
		generator = clean("generator", html.UnescapeString(string(m[1])))
	}
	w.Technologies = technologies(w, generator)
	return w, redacted, nil
}

// signatures are matched against allowlisted headers, the title and the
// generator tag. A match is what the server says about itself, not proof.
var signatures = []struct{ in, text, name string }{
	{"server", "nginx", "nginx"}, {"server", "apache", "Apache HTTP Server"}, {"server", "caddy", "Caddy"}, {"server", "microsoft-iis", "Microsoft IIS"},
	{"server", "envoy", "Envoy"}, {"server", "traefik", "Traefik"}, {"server", "jetty", "Jetty"}, {"server", "gunicorn", "Gunicorn"},
	{"server", "uvicorn", "Uvicorn"}, {"server", "werkzeug", "Werkzeug (development server)"}, {"server", "simplehttp", "Python http.server (development server)"},
	{"server", "kestrel", "Kestrel"}, {"server", "minio", "MinIO"}, {"server", "openresty", "OpenResty"}, {"server", "lighttpd", "lighttpd"},
	{"x-powered-by", "express", "Express"}, {"x-powered-by", "php", "PHP"}, {"x-powered-by", "asp.net", "ASP.NET"}, {"x-powered-by", "next.js", "Next.js"},
	{"title", "grafana", "Grafana"}, {"title", "jenkins", "Jenkins"}, {"title", "gitlab", "GitLab"}, {"title", "gitea", "Gitea"}, {"title", "prometheus", "Prometheus"},
	{"title", "kibana", "Kibana"}, {"title", "portainer", "Portainer"}, {"title", "phpmyadmin", "phpMyAdmin"}, {"title", "pgadmin", "pgAdmin"},
	{"title", "adminer", "Adminer"}, {"title", "vite +", "Vite (development server)"}, {"title", "sonarqube", "SonarQube"}, {"title", "swagger ui", "Swagger UI"},
}

func technologies(w model.WebEvidence, generator string) []string {
	var out []string
	for _, s := range signatures {
		v := w.Headers[s.in]
		if s.in == "title" {
			v = w.Title
		}
		if len(out) < model.MaxHeaders-1 && strings.Contains(strings.ToLower(v), s.text) {
			out = append(out, s.name)
		}
	}
	if generator != "" {
		out = append(out, generator)
	}
	return out
}

package protocol

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/budget"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/policy"
	"github.com/n0bra1nce11/Netra/internal/testnet"
	"github.com/n0bra1nce11/Netra/internal/transport"
)

const secret = "SYNTHETICs3cr3tVALUE"

func lab(t *testing.T, ports ...uint16) (*testnet.Net, *Prober, model.Approval) {
	t.Helper()
	n, c := testnet.New(), config.Default()
	c.Budget.ProbeTimeout = 500 * time.Millisecond
	p := policy.New(n, c, time.Now)
	plan, err := p.Preview(t.Context(), model.Scope{Interface: "test0", Targets: []string{"10.77.0.5", "10.77.0.6"},
		Hostnames: []model.HostMapping{{Name: "app.test", Address: netip.MustParseAddr("10.77.0.5")}, {Name: "other.test", Address: netip.MustParseAddr("10.77.0.6")}}},
		model.Profile{Name: "t", Ports: ports, Methods: model.ActiveMethods})
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Authorize(plan, model.Acknowledgement{Authorized: true})
	if err != nil {
		t.Fatal(err)
	}
	return n, New(transport.New(p, budget.New(c.Budget), n.Dial)), a
}

func serve(t *testing.T, n *testnet.Net, target string, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	n.Serve(target, s.Listener.Addr().String())
	return s
}

func probe(t *testing.T, p *Prober, a model.Approval, target, host string) model.Observation {
	t.Helper()
	obs, err := p.WebProbe(t.Context(), a, netip.MustParseAddrPort(target), host)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 {
		t.Fatalf("%d observations", len(obs))
	}
	if err := model.ValidateObservation(obs[0]); err != nil {
		t.Fatalf("invalid observation: %v", err)
	}
	return obs[0]
}

func TestHTTPOnNonstandardPort(t *testing.T) {
	n, p, a := lab(t, 18181)
	serve(t, n, "10.77.0.5:18181", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		io.WriteString(w, `<html><head><meta name="generator" content="WordPress 6.4"><title> Build &amp; Deploy
			board </title></head>`)
	})
	o := probe(t, p, a, "10.77.0.5:18181", "")
	w := o.Web
	if w.Scheme != "http" || w.Status != 200 || w.Title != "Build & Deploy board" || w.Headers["server"] != "nginx/1.25.3" ||
		o.State != model.PortOpen || o.Evidence.Confidence != model.ConfidenceObserved || o.Evidence.Method != model.MethodHTTP {
		t.Errorf("%+v %+v", o, w)
	}
	if s := strings.Join(w.Technologies, ","); !strings.Contains(s, "nginx") || !strings.Contains(s, "WordPress") {
		t.Errorf("technologies %q", s)
	}
}

func certFor(t *testing.T, name string, notAfter time.Time) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func serveTLS(t *testing.T, n *testnet.Net, target string, c tls.Certificate, h http.HandlerFunc) {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
	s.Config.ErrorLog = nil
	s.StartTLS()
	t.Cleanup(s.Close)
	n.Serve(target, s.Listener.Addr().String())
}

func TestHTTPSOnNonstandardPort(t *testing.T) {
	n, p, a := lab(t, 18182)
	serveTLS(t, n, "10.77.0.5:18182", certFor(t, "app.test", time.Now().Add(time.Hour)), func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "<title>Secure</title>")
	})
	o := probe(t, p, a, "10.77.0.5:18182", "app.test")
	if o.Web.Scheme != "https" || o.Web.Title != "Secure" || o.Hostname != "app.test" || o.Web.Certificate == nil {
		t.Fatalf("%+v", o.Web)
	}
	c := o.Web.Certificate
	if !c.SelfSigned || c.Trusted || c.Expired || !c.NameMatches || len(c.Fingerprint) != 64 || c.Names[0] != "app.test" || !strings.HasPrefix(c.TLSVersion, "TLS 1.") {
		t.Errorf("%+v", c)
	}
}

func TestCertExpiryMismatch(t *testing.T) {
	n, p, a := lab(t, 443)
	serveTLS(t, n, "10.77.0.5:443", certFor(t, "elsewhere.test", time.Now().Add(-time.Hour)), func(w http.ResponseWriter, r *http.Request) {})
	for _, host := range []string{"", "app.test"} {
		c := probe(t, p, a, "10.77.0.5:443", host).Web.Certificate
		if c == nil || !c.Expired || c.NameMatches || c.Trusted || c.ValidationDetail == "" {
			t.Errorf("host %q: %+v", host, c)
		}
	}
}

func TestRootOnlyAndNoCookies(t *testing.T) {
	n, p, a := lab(t, 80)
	var mu sync.Mutex
	var seen []string
	serve(t, n, "10.77.0.5:80", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Method+" "+r.RequestURI+" "+r.Host)
		for _, h := range []string{"Cookie", "Authorization", "Referer", "Origin"} {
			if r.Header.Get(h) != "" {
				t.Errorf("sent %s", h)
			}
		}
		if b, _ := io.ReadAll(r.Body); len(b) != 0 {
			t.Errorf("sent a body: %q", b)
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: secret})
		io.WriteString(w, `<title>x</title><link rel="icon" href="/favicon.ico"><script src="/a.js"></script><img src="/b.png">`)
	})
	for range 2 {
		o := probe(t, p, a, "10.77.0.5:80", "app.test")
		if b, _ := json.Marshal(o); strings.Contains(string(b), secret) || strings.Contains(string(b), "cookie") {
			t.Errorf("cookie kept: %s", b)
		}
	}
	if fmt.Sprint(seen) != "[GET / app.test GET / app.test]" {
		t.Errorf("requests: %v", seen)
	}
}

func TestNoRedirectFollow(t *testing.T) {
	n, p, a := lab(t, 80)
	serve(t, n, "10.77.0.6:80", func(http.ResponseWriter, *http.Request) { t.Error("the redirect was followed") })
	serve(t, n, "10.77.0.5:80", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Errorf("requested %s", r.URL)
		}
		w.Header().Set("Location", "http://10.77.0.6/next")
		w.WriteHeader(302)
	})
	o := probe(t, p, a, "10.77.0.5:80", "")
	if o.Web.Status != 302 || o.Web.RedirectTo != "http://10.77.0.6/next" {
		t.Errorf("%+v", o.Web)
	}
	for _, d := range n.Dials() {
		if d.Addr().String() != "10.77.0.5" {
			t.Errorf("connected to %s", d)
		}
	}
}

func TestRedirectSecretQueryNotStored(t *testing.T) {
	n, p, a := lab(t, 80)
	serve(t, n, "10.77.0.5:80", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://u:"+secret+"@sso.test/login?code="+secret+"#"+secret)
		w.Header().Set("Server", "x token="+secret)
		w.Header().Set("WWW-Authenticate", "Bearer "+secret)
		w.WriteHeader(302)
	})
	o := probe(t, p, a, "10.77.0.5:80", "")
	b, _ := json.Marshal(o)
	if strings.Contains(string(b), secret) || !o.Evidence.Redacted || o.Web.RedirectTo != "https://sso.test/login" || o.Web.Headers["www-authenticate"] != "Bearer" {
		t.Errorf("%s", b)
	}
}

func TestProxyEnvironmentIgnored(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the proxy was used") }))
	defer proxy.Close()
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY"} {
		t.Setenv(k, proxy.URL)
	}
	n, p, a := lab(t, 80)
	serve(t, n, "10.77.0.5:80", func(w http.ResponseWriter, r *http.Request) {})
	probe(t, p, a, "10.77.0.5:80", "app.test")
}

// A host name is only ever used with the address the user approved for it.
func TestRebindingRefused(t *testing.T) {
	n, p, a := lab(t, 80)
	hit := func(http.ResponseWriter, *http.Request) { t.Error("connected") }
	serve(t, n, "10.77.0.5:80", hit)
	serve(t, n, "10.77.0.6:80", hit)
	for _, c := range [][2]string{{"10.77.0.6:80", "app.test"}, {"10.77.0.5:80", "other.test"}, {"10.77.0.5:80", "unknown.test"}, {"10.77.0.5:80", "localhost"}, {"10.77.0.9:80", ""}} {
		if _, err := p.WebProbe(t.Context(), a, netip.MustParseAddrPort(c[0]), c[1]); !errors.Is(err, policy.ErrDenied) {
			t.Errorf("%v: %v", c, err)
		}
	}
	if len(n.Dials()) != 0 {
		t.Errorf("dialled %v", n.Dials())
	}
}

func TestKnownVhostScope(t *testing.T) {
	n, p, a := lab(t, 80)
	serve(t, n, "10.77.0.5:80", func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "app.test" {
			io.WriteString(w, "<title>App</title>")
		} else {
			io.WriteString(w, "<title>Default</title>")
		}
	})
	if o := probe(t, p, a, "10.77.0.5:80", ""); o.Web.Title != "Default" || o.Hostname != "" {
		t.Errorf("%+v", o.Web)
	}
	if o := probe(t, p, a, "10.77.0.5:80", "app.test"); o.Web.Title != "App" {
		t.Errorf("%+v", o.Web)
	}
}

func raw(t *testing.T, n *testnet.Net, target string, h func(net.Conn)) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); h(c) }()
		}
	}()
	n.Serve(target, l.Addr().String())
}

func Test64KiBCapAndDecompression(t *testing.T) {
	n, p, a := lab(t, 80, 81, 82, 83, 84)
	pad := strings.Repeat("x", MaxBody)
	serve(t, n, "10.77.0.5:80", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, pad+"<title>late</title>") })
	if o := probe(t, p, a, "10.77.0.5:80", ""); o.Web.Title != "" || !o.Web.Truncated {
		t.Errorf("read past the limit: %+v", o.Web)
	}
	serve(t, n, "10.77.0.5:81", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		io.WriteString(z, "<title>zipped</title>")
		zeros := make([]byte, 1<<20)
		for range 200 { // 200 MiB unpacked
			if _, err := z.Write(zeros); err != nil {
				return
			}
		}
		z.Close()
	})
	start := time.Now()
	if o := probe(t, p, a, "10.77.0.5:81", ""); o.Web.Title != "zipped" || !o.Web.Truncated {
		t.Errorf("%+v", o.Web)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %s", d)
	}
	// Endless headers, and a body that trickles past the deadline.
	raw(t, n, "10.77.0.5:82", func(c net.Conn) {
		io.WriteString(c, "HTTP/1.1 200 OK\r\n")
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(c, "X-%d: %s\r\n", i, pad[:1000]); err != nil {
				return
			}
		}
	})
	if obs, err := p.WebProbe(t.Context(), a, netip.MustParseAddrPort("10.77.0.5:82"), ""); err != nil || len(obs) != 0 {
		t.Errorf("endless headers: %v %v", obs, err)
	}
	raw(t, n, "10.77.0.5:83", func(c net.Conn) {
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n<title>slow</title>")
		for {
			if _, err := c.Write([]byte{' '}); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	start = time.Now()
	if o := probe(t, p, a, "10.77.0.5:83", ""); o.Web.Title != "slow" || !o.Web.Truncated {
		t.Errorf("%+v", o.Web)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("trickled body took %s", d)
	}
	raw(t, n, "10.77.0.5:84", func(c net.Conn) { io.Copy(c, bytes.NewReader([]byte("not http\r\n\r\n"))) })
	if obs, err := p.WebProbe(t.Context(), a, netip.MustParseAddrPort("10.77.0.5:84"), ""); err != nil || len(obs) != 0 {
		t.Errorf("not http: %v %v", obs, err)
	}
}

func TestHostileTitleAndSecret(t *testing.T) {
	n, p, a := lab(t, 80)
	serve(t, n, "10.77.0.5:80", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "=cmd|' /C calc'!A0")
		io.WriteString(w, "<title>\x1b[31m<script>alert(1)</script>\u202e password="+secret+" "+strings.Repeat("A ", 3000)+"</title>")
	})
	o := probe(t, p, a, "10.77.0.5:80", "")
	if strings.Contains(o.Web.Title, secret) || strings.ContainsAny(o.Web.Title, "\x1b\u202e") || len(o.Web.Title) > 256 || !o.Evidence.Redacted {
		t.Errorf("%q", o.Web.Title)
	}
}

func TestInspect(t *testing.T) {
	n, p, a := lab(t, 22, 3306, 8080, 9100, 6000)
	raw(t, n, "10.77.0.5:22", func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_9.6\r\n"); io.Copy(io.Discard, c) })
	silent := func(c net.Conn) {
		b, _ := io.ReadAll(c)
		if len(b) != 0 {
			t.Errorf("a printer or database port received %q", b)
		}
	}
	raw(t, n, "10.77.0.5:9100", silent)
	raw(t, n, "10.77.0.5:3306", silent)
	raw(t, n, "10.77.0.5:6000", func(c net.Conn) { io.Copy(io.Discard, c) })
	serve(t, n, "10.77.0.5:8080", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "<title>"+r.Host+"</title>") })
	inspect := func(port uint16) []model.Observation {
		target := netip.AddrPortFrom(netip.MustParseAddr("10.77.0.5"), port)
		c, err := p.g.Dial(t.Context(), a, target)
		if err != nil {
			t.Fatal(err)
		}
		obs, err := p.Inspect(t.Context(), a, target, c)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			if err := model.ValidateObservation(o); err != nil {
				t.Errorf("port %d: %v", port, err)
			}
		}
		return obs
	}
	if o := inspect(22); len(o) != 1 || o[0].Service.Name != "ssh" || o[0].Service.Confidence != model.ConfidenceObserved || o[0].Evidence.Method != model.MethodGreeting {
		t.Errorf("%+v", o[0].Service)
	}
	if o := inspect(3306); len(o) != 1 || o[0].Service.Name != "mysql" || o[0].Service.Confidence != model.ConfidenceInferred {
		t.Errorf("%+v", o[0].Service)
	}
	inspect(9100)
	if o := inspect(6000); len(o) != 1 || o[0].Service.Confidence != model.ConfidenceUnknown {
		t.Errorf("%+v", o[0].Service)
	}
	o := inspect(8080)
	if len(o) != 3 || o[0].Service.Name != "http" || o[0].Service.Confidence != model.ConfidenceObserved || o[1].Hostname != "" || o[2].Web.Title != "app.test:8080" {
		t.Errorf("%+v", o)
	}
}

// A service that has spoken is never sent an HTTP request, whatever it said
// and wherever it listens.
func TestNoWebProbeAfterGreeting(t *testing.T) {
	for name, c := range map[string]struct {
		text  string
		delay time.Duration
	}{
		"vnc": {"RFB 003.008\n", 0}, "pop3": {"+OK\r\n", 0}, "imap": {"* OK IMAP4rev1\r\n", 0}, "ambiguous": {"220 ready\r\n", 0},
		"telnet": {"\xff\xfd\x18", 0}, "late": {"SSH-2.0-OpenSSH_9.6\r\n", 350 * time.Millisecond},
	} {
		n, p, a := lab(t, 2222)
		raw(t, n, "10.77.0.5:2222", func(c2 net.Conn) {
			time.Sleep(c.delay)
			io.WriteString(c2, c.text)
			if b, _ := io.ReadAll(c2); len(b) != 0 {
				t.Errorf("%s: received %q", name, b)
			}
		})
		target := netip.MustParseAddrPort("10.77.0.5:2222")
		conn, err := p.g.Dial(t.Context(), a, target)
		if err != nil {
			t.Fatal(err)
		}
		if obs, err := p.Inspect(t.Context(), a, target, conn); err != nil || len(obs) != 1 {
			t.Errorf("%s: %+v %v", name, obs, err)
		}
		if k := len(n.Dials()); k != 1 {
			t.Errorf("%s: %d connections", name, k)
		}
	}
}

func TestProbeCancel(t *testing.T) {
	n, p, a := lab(t, 80)
	raw(t, n, "10.77.0.5:80", func(c net.Conn) { io.Copy(io.Discard, c) })
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	if _, err := p.WebProbe(ctx, a, netip.MustParseAddrPort("10.77.0.5:80"), ""); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Errorf("cancelling took %s", d)
	}
}

func FuzzReadPage(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 20\r\n\r\n<title>hello</title>"))
	f.Add([]byte("HTTP/1.1 302 Found\r\nLocation: /a?b=c\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08"))
	f.Fuzz(func(t *testing.T, b []byte) {
		w, _, err := readPage(bytes.NewReader(b))
		if err != nil {
			return
		}
		w.Scheme = "http"
		o := model.Observation{ID: "x", Kind: model.KindWeb, Address: "10.0.0.1", Port: 80, Protocol: "tcp", State: model.PortOpen, Web: &w,
			Evidence: model.Evidence{Method: model.MethodHTTP, Source: model.SourceNative, ObservedAt: time.Unix(1, 0), ScopeDigest: "d", Vantage: "v", Confidence: model.ConfidenceObserved}}
		if err := model.ValidateObservation(o); err != nil {
			t.Fatalf("%v: %+v", err, w)
		}
	})
}

type counter struct {
	next func() []byte
	rest []byte
	n    int
}

func (c *counter) Read(b []byte) (int, error) {
	if len(c.rest) == 0 {
		c.rest = c.next()
	}
	k := copy(b, c.rest)
	c.rest = c.rest[k:]
	c.n += k
	return k, nil
}

// Neither framing nor preliminary responses let a server send without end.
func TestEndlessResponsesAreCut(t *testing.T) {
	first := true
	for name, next := range map[string]func() []byte{
		"chunk framing": func() []byte {
			if first {
				first = false
				return []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
			}
			return []byte("1;" + strings.Repeat("x", 1000) + "\r\na\r\n")
		},
		"informational": func() []byte { return []byte("HTTP/1.1 100 Continue\r\n\r\n") },
		"header":        func() []byte { return []byte("HTTP/1.1 200 OK\r\nX: " + strings.Repeat("x", 4000)) },
	} {
		c := &counter{next: next}
		done := make(chan struct{})
		go func() { readPage(c); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: still reading after %d bytes", name, c.n)
		}
		if c.n > maxWire+4096 {
			t.Errorf("%s: read %d bytes", name, c.n)
		}
		if name == "informational" && c.n > 8192 {
			t.Errorf("read %d bytes of preliminary responses", c.n)
		}
	}
}

func TestCertificateNamesAreBounded(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	for i := range 500 {
		tpl.DNSNames = append(tpl.DNSNames, fmt.Sprintf("n%d.test", i))
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := certificate(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}, "n0.test", time.Now())
	if len(c.Names) != model.MaxCertNames {
		t.Errorf("%d names kept", len(c.Names))
	}
}

// A server that speaks TLS but refuses this client must not be recorded as an
// unencrypted page because of its answer to the plain request.
func TestRefusedHandshakeIsNotPlainHTTP(t *testing.T) {
	for _, port := range []uint16{443, 8080} {
		n, p, a := lab(t, port)
		target := netip.AddrPortFrom(netip.MustParseAddr("10.77.0.5"), port)
		s := httptest.NewUnstartedServer(http.NotFoundHandler())
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { return nil, errors.New("no such name") }}
		s.StartTLS()
		t.Cleanup(s.Close)
		n.Serve(target.String(), s.Listener.Addr().String())
		obs, err := p.WebProbe(t.Context(), a, target, "")
		if err != nil || len(obs) != 1 || obs[0].Kind != model.KindService || obs[0].Evidence.Method != model.MethodTLS {
			t.Errorf("port %d: %v %+v", port, err, obs)
		}
	}
	// A web server that really answers 400 is still one.
	n, p, a := lab(t, 8080)
	serve(t, n, "10.77.0.5:8080", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(400) })
	if o := probe(t, p, a, "10.77.0.5:8080", ""); o.Web == nil || o.Web.Status != 400 {
		t.Errorf("%+v", o)
	}
}

func TestSelfSignedWithoutAuthority(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "box"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, x, x, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := certificate(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}, "box", time.Now())
	if !c.SelfSigned || c.ValidationDetail != "self-signed" {
		t.Errorf("%+v", c)
	}
}

// Whoever declines a handshake speaks TLS, also if a plain request gets nothing.
func TestRefusedHandshakeAlone(t *testing.T) {
	for _, port := range []uint16{443, 8080, 18080} {
		n, p, a := lab(t, port)
		target := netip.AddrPortFrom(netip.MustParseAddr("10.77.0.5"), port)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				b := make([]byte, 4096)
				if k, _ := c.Read(b); k > 0 && b[0] == 22 { // a handshake record
					c.Write([]byte{21, 3, 3, 0, 2, 2, 40}) // alert: handshake failure
				}
				c.Close()
			}
		}()
		n.Serve(target.String(), l.Addr().String())
		obs, err := p.WebProbe(t.Context(), a, target, "")
		if err != nil || len(obs) != 1 || obs[0].Kind != model.KindService || obs[0].Evidence.Method != model.MethodTLS {
			t.Errorf("port %d: %v %+v", port, err, obs)
		}
	}
}

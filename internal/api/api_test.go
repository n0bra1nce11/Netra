package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/n0bra1nce11/Netra/internal/app"
	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/storage"
	"github.com/n0bra1nce11/Netra/internal/testnet"
)

const addr = "127.0.0.1:9878"

type rig struct {
	t           *testing.T
	app         *app.App
	api         *Server
	net         *testnet.Net
	cookie, key string
}

func newRig(t *testing.T) *rig {
	dir := filepath.Join(t.TempDir(), "state")
	st, err := storage.Open(t.Context(), dir, storage.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	n := testnet.New()
	c := config.Default()
	c.Budget.AttemptsPerSecond, c.Budget.ConnectTimeout, c.Budget.ProbeTimeout = 50, 200*time.Millisecond, 200*time.Millisecond
	a := app.New(app.Deps{Store: st, Net: n, Config: c, Dial: n.Dial, Dir: dir, Now: time.Now})
	t.Cleanup(a.Close)
	s, err := New(a, Options{Addr: addr, Assets: fstest.MapFS{"index.html": {Data: []byte("<!doctype html>app")}, "assets/a.js": {Data: []byte("1")}}})
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, app: a, api: s, net: n}
	w := r.raw("POST", "/api/v1/session", map[string]string{"token": s.Issue()}, nil)
	var got struct {
		Key string `json:"key"`
	}
	if json.Unmarshal(w.Body.Bytes(), &got); w.Code != 200 || got.Key == "" || len(w.Result().Cookies()) != 1 {
		t.Fatalf("no session: %d %s", w.Code, w.Body)
	}
	k := w.Result().Cookies()[0]
	if !k.HttpOnly || k.SameSite != http.SameSiteStrictMode || k.Path != "/api/" || strings.Contains(w.Body.String(), k.Value) {
		t.Errorf("the cookie is not protected: %+v", k)
	}
	r.cookie, r.key = k.Value, got.Key
	return r
}

// raw sends a same-origin request without credentials; edit can change it.
func (r *rig) raw(method, path string, body any, edit func(*http.Request)) *httptest.ResponseRecorder {
	var b io.Reader = http.NoBody
	switch x := body.(type) {
	case nil:
	case string:
		b = strings.NewReader(x)
	default:
		j, _ := json.Marshal(x)
		b = bytes.NewReader(j)
	}
	q := httptest.NewRequest(method, "http://"+addr+path, b)
	q.Header.Set("Sec-Fetch-Site", "same-origin")
	if method != "GET" {
		q.Header.Set("Origin", "http://"+addr)
		q.Header.Set("Content-Type", "application/json")
	}
	if edit != nil {
		edit(q)
	}
	w := httptest.NewRecorder()
	r.api.ServeHTTP(w, q)
	return w
}

func (r *rig) login(q *http.Request) {
	q.AddCookie(&http.Cookie{Name: cookieName(r.key), Value: r.cookie})
	q.Header.Set(keyHeader, r.key)
}

func (r *rig) do(method, path string, body, out any) int {
	r.t.Helper()
	w := r.raw(method, path, body, r.login)
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			r.t.Fatalf("%s %s: %d %v %s", method, path, w.Code, err, w.Body)
		}
	}
	return w.Code
}

func (r *rig) approve(targets []string, ports ...uint16) model.Approval {
	r.t.Helper()
	in := map[string]any{"scope": model.Scope{Interface: "test0", Targets: targets}, "profile": map[string]any{"name": "custom", "ports": ports, "methods": model.ActiveMethods}}
	var p model.Plan
	if c := r.do("POST", "/api/v1/scopes/preview", in, &p); c != 200 {
		r.t.Fatalf("preview: %d", c)
	}
	in["digest"], in["acknowledgement"] = p.Digest, model.Acknowledgement{Authorized: true, ValidFor: 2 * time.Hour}
	var a model.Approval
	if c := r.do("POST", "/api/v1/scopes/approve", in, &a); c != 201 {
		r.t.Fatalf("approve: %d", c)
	}
	return a
}

func TestLoopbackOnly(t *testing.T) {
	r := newRig(t)
	for _, a := range []string{"0.0.0.0:9878", ":9878", "10.77.0.2:9878", "[::]:9878", "localhost:9878", "127.0.0.1:0x", "127.0.0.1"} {
		if _, err := New(r.app, Options{Addr: a}); err == nil {
			t.Errorf("accepted the address %q", a)
		}
	}
}

func TestHostOriginAndCSRF(t *testing.T) {
	r := newRig(t)
	set := func(k, v string) func(*http.Request) {
		return func(q *http.Request) { r.login(q); q.Header.Set(k, v) }
	}
	for name, edit := range map[string]func(*http.Request){
		"rebinding":            func(q *http.Request) { r.login(q); q.Host = "evil.test:9878" },
		"host name":            func(q *http.Request) { r.login(q); q.Host = "localhost:9878" },
		"other port":           func(q *http.Request) { r.login(q); q.Host = "127.0.0.1:80" },
		"foreign origin":       set("Origin", "http://evil.test"),
		"null origin":          set("Origin", "null"),
		"neighbouring port":    set("Origin", "http://127.0.0.1:3000"),
		"https origin":         set("Origin", "https://"+addr),
		"no origin":            func(q *http.Request) { r.login(q); q.Header.Del("Origin") },
		"cross-site":           set("Sec-Fetch-Site", "cross-site"),
		"same-site, not equal": set("Sec-Fetch-Site", "same-site"),
		"form":                 set("Content-Type", "application/x-www-form-urlencoded"),
		"plain text":           set("Content-Type", "text/plain"),
	} {
		if w := r.raw("POST", "/api/v1/monitor/start", "{}", edit); w.Code < 400 || w.Code >= 500 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if s, _ := r.app.Status(t.Context()); s.Monitoring {
		t.Fatal("a refused request had an effect")
	}
	for name, edit := range map[string]func(*http.Request){
		"rebinding": func(q *http.Request) { r.login(q); q.Host = "evil.test:9878" }, "cross-site": set("Sec-Fetch-Site", "cross-site"), "origin": set("Origin", "http://evil.test")} {
		if w := r.raw("GET", "/api/v1/status", nil, edit); w.Code != 403 && w.Code != 421 {
			t.Errorf("GET %s: %d", name, w.Code)
		}
	}
	w := r.raw("OPTIONS", "/api/v1/status", nil, func(q *http.Request) { q.Header.Set("Origin", "http://evil.test") })
	for _, h := range []*httptest.ResponseRecorder{w, r.raw("GET", "/api/v1/status", nil, r.login)} {
		if h.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Error("CORS is open")
		}
	}
}

func TestEveryProtectedEndpoint(t *testing.T) {
	r := newRig(t)
	n := 0
	for _, x := range r.api.routes {
		method, path, _ := strings.Cut(x.pattern, " ")
		path = strings.NewReplacer("{id}", "x", "{endpoint}", "y").Replace(path)
		if x.open {
			if x.pattern != "POST /api/v1/session" {
				t.Errorf("%s needs no session", x.pattern)
			}
			continue
		}
		n++
		for name, edit := range map[string]func(*http.Request){
			"nothing":  nil,
			"cookie":   func(q *http.Request) { q.AddCookie(&http.Cookie{Name: cookieName(r.key), Value: r.cookie}) },
			"key":      func(q *http.Request) { q.Header.Set(keyHeader, r.key) },
			"in query": func(q *http.Request) { q.URL.RawQuery = "key=" + r.key + "&cookie=" + r.cookie },
		} {
			if w := r.raw(method, path, "{}", edit); w.Code != 401 || !strings.Contains(w.Body.String(), `"code":"session"`) {
				t.Errorf("%s with %s: %d", x.pattern, name, w.Code)
			}
		}
	}
	if n < 40 {
		t.Errorf("only %d endpoints checked", n)
	}
	if w := r.raw("GET", "/api/v1/absent", nil, r.login); w.Code != 404 {
		t.Errorf("%d", w.Code)
	}
}

func TestCookieAloneRejected(t *testing.T) {
	r := newRig(t)
	w := r.raw("GET", "/api/v1/devices", nil, func(q *http.Request) { q.AddCookie(&http.Cookie{Name: cookieName(r.key), Value: r.cookie}) })
	if w.Code != 401 {
		t.Errorf("%d", w.Code)
	}
}

func TestAtomicTokenReplay(t *testing.T) {
	r := newRig(t)
	tok := map[string]string{"token": r.api.Issue()}
	if w := r.raw("POST", "/api/v1/session", tok, nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := r.raw("POST", "/api/v1/session", tok, nil); w.Code != 401 || strings.Contains(w.Body.String(), tok["token"]) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestLogout(t *testing.T) {
	r := newRig(t)
	if c := r.do("DELETE", "/api/v1/session", nil, nil); c != 204 {
		t.Fatal(c)
	}
	if c := r.do("GET", "/api/v1/status", nil, nil); c != 401 {
		t.Errorf("%d", c)
	}
}

func TestRequestLimits(t *testing.T) {
	r := newRig(t)
	big := `{"name":"` + strings.Repeat("x", maxBody) + `"}`
	if w := r.raw("POST", "/api/v1/applications", big, r.login); w.Code != 413 {
		t.Errorf("large body: %d", w.Code)
	}
	for _, bad := range []string{"", "{", "[]", `{"name":"x"} {}`, `{"name":"x","unknown":1}`} {
		if w := r.raw("POST", "/api/v1/applications", bad, r.login); w.Code != 400 {
			t.Errorf("%q: %d", bad, w.Code)
		}
	}
	for _, q := range []string{"limit=x", "limit=-1", "offset=1e9999"} {
		if c := r.do("GET", "/api/v1/devices?"+q, nil, nil); c != 400 {
			t.Errorf("%s: %d", q, c)
		}
	}
	h := r.api.HTTPServer()
	if h.ReadHeaderTimeout == 0 || h.ReadTimeout == 0 || h.WriteTimeout == 0 || h.IdleTimeout == 0 || h.MaxHeaderBytes == 0 || h.MaxHeaderBytes > 64<<10 {
		t.Errorf("%+v", h)
	}
	// More requests at once than there are slots are refused, not queued.
	for range maxInFlight {
		r.api.slots <- struct{}{}
	}
	if c := r.do("GET", "/api/v1/status", nil, nil); c != 503 {
		t.Errorf("%d", c)
	}
}

func TestHeaders(t *testing.T) {
	r := newRig(t)
	for _, p := range []string{"/", "/assets/a.js", "/api/v1/status", "/absent"} {
		w := r.raw("GET", p, nil, r.login)
		h := w.Header()
		if !strings.HasPrefix(h.Get("Content-Security-Policy"), "default-src 'none'") || strings.Contains(h.Get("Content-Security-Policy"), "unsafe") || h.Get("X-Content-Type-Options") != "nosniff" ||
			h.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("%s: %v", p, h)
		}
		if h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s may be cached", p)
		}
	}
	if w := r.raw("GET", "/", nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "app") {
		t.Errorf("the page itself needs no session: %d", w.Code)
	}
	if w := r.raw("GET", "/assets/", nil, nil); w.Code != 404 {
		t.Errorf("directory listing: %d", w.Code)
	}
}

func TestScanThroughAPI(t *testing.T) {
	r := newRig(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<title>Wiki</title>") }))
	defer s.Close()
	r.net.Serve("10.77.0.5:18080", s.Listener.Addr().String())
	a := r.approve([]string{"10.77.0.5"}, 18080)
	if n := len(r.net.Dials()); n != 0 {
		t.Fatalf("%d connections before the scan", n)
	}
	var j model.Job
	if c := r.do("POST", "/api/v1/scans", map[string]string{"approval_id": a.ID}, &j); c != 202 {
		t.Fatal(c)
	}
	for !j.State.Done() {
		time.Sleep(20 * time.Millisecond)
		r.do("GET", "/api/v1/jobs/"+j.ID, nil, &j)
	}
	var ends model.Page[model.Endpoint]
	r.do("GET", "/api/v1/endpoints?search=wiki", nil, &ends)
	if j.State != model.JobCompleted || ends.Total != 1 {
		t.Fatalf("%+v %+v", j, ends)
	}
	var x model.Application
	if c := r.do("POST", "/api/v1/applications", map[string]any{"name": "Wiki", "tags": []string{"docs"}}, &x); c != 201 {
		t.Fatal(c)
	}
	if c := r.do("PUT", "/api/v1/applications/"+x.ID+"/links/"+ends.Items[0].ID, map[string]string{"environment": "test"}, nil); c != 204 {
		t.Fatal(c)
	}
	r.do("GET", "/api/v1/applications/"+x.ID, nil, &x)
	if len(x.Links) != 1 {
		t.Errorf("%+v", x)
	}
	for _, p := range []string{"status", "interfaces", "profiles", "approvals", "jobs", "runs", "runs/" + j.RunID, "runs/" + j.RunID + "/observations", "devices", "services", "applications", "suggestions",
		"topology", "summary", "findings", "changes", "schedules", "schedules/events", "settings", "doctor", "history?subject=application:" + x.ID, "compare?before=" + j.RunID + "&after=" + j.RunID} {
		if c := r.do("GET", "/api/v1/"+p, nil, new(any)); c != 200 {
			t.Errorf("%s: %d", p, c)
		}
	}
	if c := r.do("POST", "/api/v1/approvals/"+a.ID+"/revoke", nil, nil); c != 204 {
		t.Error(c)
	}
	var e struct{ Error, Code string }
	if c := r.do("POST", "/api/v1/scans", map[string]string{"approval_id": a.ID}, &e); c != 403 || e.Code != "denied" || e.Error == "" {
		t.Errorf("%d %+v", c, e)
	}
	if c := r.do("GET", "/api/v1/runs/absent", nil, nil); c != 404 {
		t.Error(c)
	}
}

func TestDownloadRequiresAuth(t *testing.T) {
	r := newRig(t)
	a := r.approve([]string{"10.77.0.5"}, 80)
	run, err := r.app.RunScan(t.Context(), a.ID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	in := map[string]any{"run_ids": []string{run.ID}, "format": "html"}
	if w := r.raw("POST", "/api/v1/reports", in, nil); w.Code != 401 {
		t.Errorf("%d", w.Code)
	}
	w := r.raw("POST", "/api/v1/reports", in, r.login)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") || strings.Contains(w.Body.String(), "10.77.0.5") {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	in["addresses"] = true
	if w := r.raw("POST", "/api/v1/reports", in, r.login); !strings.Contains(w.Body.String(), "10.77.0.5") {
		t.Error("the user's choice was ignored")
	}
}

func TestImportThroughAPI(t *testing.T) {
	r := newRig(t)
	b, err := os.ReadFile("../adapter/testdata/scan.xml")
	if err != nil {
		t.Fatal(err)
	}
	xml := func(q *http.Request) { r.login(q); q.Header.Set("Content-Type", "application/xml") }
	if w := r.raw("POST", "/api/v1/import", string(b), xml); w.Code != 201 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := r.raw("POST", "/api/v1/import", "<x", xml); w.Code != 400 {
		t.Errorf("%d", w.Code)
	}
	if len(r.net.Dials()) != 0 {
		t.Error("an import sent traffic")
	}
}

// live serves the API on a real socket, for streaming.
func (r *rig) live() (string, *http.Client) {
	s := httptest.NewUnstartedServer(nil)
	a := s.Listener.Addr().String()
	api, err := New(r.app, Options{Addr: a})
	if err != nil {
		r.t.Fatal(err)
	}
	api.auth = r.api.auth
	s.Config = api.HTTPServer()
	s.Start()
	r.t.Cleanup(s.Close)
	return "http://" + a, s.Client()
}

func (r *rig) stream(ctx context.Context) (*http.Response, string, *http.Client) {
	r.t.Helper()
	base, c := r.live()
	q, _ := http.NewRequestWithContext(ctx, "GET", base+"/api/v1/events", nil)
	r.login(q)
	resp, err := c.Do(q)
	if err != nil {
		r.t.Fatal(err)
	}
	return resp, base, c
}

func TestSSEAuthNoQuerySecret(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resp, base, c := r.stream(ctx)
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	if x, err := c.Get(base + "/api/v1/events?key=" + r.key); err != nil || x.StatusCode != 401 {
		t.Errorf("a key in the address was accepted: %v %v", x, err)
	}
	a := r.approve([]string{"10.77.0.0/28"}, 80)
	if _, err := r.app.StartScan(t.Context(), a.ID); err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 1)
	go func() {
		s := bufio.NewScanner(resp.Body)
		for s.Scan() {
			if strings.Contains(s.Text(), `"running"`) {
				seen <- s.Text()
				return
			}
		}
	}()
	select {
	case line := <-seen:
		if strings.Contains(line, r.key) || strings.Contains(line, r.cookie) {
			t.Error("credentials in the stream")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no event for the job")
	}
}

func TestSSEEndsWithSession(t *testing.T) {
	r := newRig(t)
	old := heartbeat
	heartbeat = 50 * time.Millisecond
	defer func() { heartbeat = old }()
	resp, _, _ := r.stream(t.Context())
	defer resp.Body.Close()
	r.do("DELETE", "/api/v1/session", nil, nil)
	done := make(chan struct{})
	go func() { io.Copy(io.Discard, resp.Body); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Error("the stream outlived its session")
	}
}

// Closing the browser ends its stream and nothing else.
func TestCancelDoesNotStopBackgroundMonitoring(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithCancel(t.Context())
	resp, _, _ := r.stream(ctx)
	if c := r.do("POST", "/api/v1/monitor/start", nil, nil); c != 204 {
		t.Fatal(c)
	}
	a := r.approve([]string{"10.77.0.0/26"}, 80)
	var j model.Job
	r.do("POST", "/api/v1/scans", map[string]string{"approval_id": a.ID}, &j)
	cancel()
	resp.Body.Close()
	r.do("DELETE", "/api/v1/session", nil, nil)
	time.Sleep(100 * time.Millisecond)
	s, _ := r.app.Status(t.Context())
	if j, _ = r.app.Job(j.ID); !s.Monitoring || j.State != model.JobRunning {
		t.Errorf("monitoring %v, job %s", s.Monitoring, j.State)
	}
}

func TestSchedulesThroughAPI(t *testing.T) {
	r := newRig(t)
	a := r.approve([]string{"10.77.0.5"}, 80)
	in := map[string]any{"name": "x", "interval_minutes": 5, "approval_id": a.ID}
	if c := r.do("POST", "/api/v1/schedules", in, nil); c != 400 {
		t.Errorf("five minutes: %d", c)
	}
	in["interval_minutes"] = 60
	var s model.Schedule
	if c := r.do("POST", "/api/v1/schedules", in, &s); c != 201 || s.State != model.ScheduleEnabled {
		t.Fatalf("%d %+v", c, s)
	}
	if c := r.do("POST", "/api/v1/schedules/"+s.ID+"/disable", nil, nil); c != 204 {
		t.Error(c)
	}
	if c := r.do("PUT", "/api/v1/schedules/"+s.ID, in, &s); c != 200 || s.State != model.ScheduleEnabled {
		t.Errorf("%d", c)
	}
	if c := r.do("DELETE", "/api/v1/schedules/"+s.ID, nil, nil); c != 204 {
		t.Error(c)
	}
}

// One browser has one set of cookies for all its tabs.
func TestSecondDashboardKeepsTheFirst(t *testing.T) {
	r := newRig(t)
	w := r.raw("POST", "/api/v1/session", map[string]string{"token": r.api.Issue()}, r.login)
	second := w.Result().Cookies()[0]
	if second.Name == cookieName(r.key) {
		t.Fatal("the new cookie replaces the old one")
	}
	if w := r.raw("GET", "/api/v1/status", nil, func(q *http.Request) { r.login(q); q.AddCookie(second) }); w.Code != 200 {
		t.Errorf("the first dashboard was signed out: %d", w.Code)
	}
}

func TestBaselineRunIsNotDeleted(t *testing.T) {
	r := newRig(t)
	a := r.approve([]string{"10.77.0.5"}, 80)
	run, err := r.app.RunScan(t.Context(), a.ID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.app.SetBaseline(t.Context(), run.ID); err != nil {
		t.Fatal(err)
	}
	w := r.raw("DELETE", "/api/v1/runs/"+run.ID, nil, r.login)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "baseline") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// The documentation names every endpoint there is, and no other.
func TestRoutesAreDocumented(t *testing.T) {
	b, err := os.ReadFile("../../docs/API.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]bool{}
	for _, m := range regexp.MustCompile("`([A-Z]+) (/[^` ]*)`").FindAllStringSubmatch(string(b), -1) {
		doc[m[1]+" /api/v1"+m[2]] = true
	}
	for _, x := range newRig(t).api.routes {
		if !doc[x.pattern] {
			t.Errorf("docs/API.md does not have %s", x.pattern)
		}
		delete(doc, x.pattern)
	}
	for x := range doc {
		t.Errorf("docs/API.md has %s, which does not exist", x)
	}
}

func TestSettingsAndNetworksThroughAPI(t *testing.T) {
	r := newRig(t)
	var s struct {
		Restart bool
		Saved   []config.Setting
	}
	if r.do("GET", "/api/v1/settings", nil, &s); s.Restart && len(s.Saved) == 0 {
		t.Fatalf("%+v", s)
	}
	if c := r.do("PUT", "/api/v1/settings", map[string]string{"attempts_per_second": "9999"}, nil); c != 400 {
		t.Errorf("beyond the ceiling: %d", c)
	}
	if c := r.do("PUT", "/api/v1/settings", map[string]string{"attempts_per_second": "7"}, nil); c != 204 {
		t.Errorf("%d", c)
	}
	if r.do("GET", "/api/v1/settings", nil, &s); !s.Restart || s.Saved[3].Value != "7" {
		t.Errorf("%+v", s)
	}
	if r.app.Config.Budget.AttemptsPerSecond == 7 {
		t.Error("the running limiter must not be said to have changed")
	}
	run, err := r.app.RunScan(t.Context(), r.approve([]string{"10.77.0.5"}, 80).ID, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := r.do("PUT", "/api/v1/networks/"+run.NetworkID, map[string]string{"name": "Lab"}, nil); c != 204 {
		t.Errorf("%d", c)
	}
	if c := r.do("PUT", "/api/v1/networks/none", map[string]string{"name": "X"}, nil); c != 404 {
		t.Errorf("%d", c)
	}
	var n struct{ Networks []app.Network }
	if r.do("GET", "/api/v1/topology", nil, &n); n.Networks[0].Name != "Lab" {
		t.Errorf("%+v", n)
	}
}

func TestPlacesThroughTheAPI(t *testing.T) {
	r := newRig(t)
	in := map[string]any{"scope": model.Scope{Interface: "test0", Targets: []string{"10.77.0.5"}}, "profile": map[string]any{"name": "custom", "ports": []int{18080}, "methods": model.ActiveMethods}, "place": map[string]string{"name": "Office"}}
	var plan model.Plan
	r.do("POST", "/api/v1/scopes/preview", in, &plan)
	in["digest"], in["acknowledgement"] = plan.Digest, model.Acknowledgement{Authorized: true, ValidFor: 2 * time.Hour}
	var a model.Approval
	if c := r.do("POST", "/api/v1/scopes/approve", in, &a); c != 201 {
		t.Fatalf("%d", c)
	}
	if _, err := r.app.RunScan(t.Context(), a.ID, "", nil); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Places []model.Place `json:"places"`
		Here   []model.Here  `json:"here"`
	}
	if c := r.do("GET", "/api/v1/places", nil, &got); c != 200 || len(got.Places) != 1 || got.Places[0].Name != "Office" || !got.Places[0].Connected || len(got.Here) != 1 {
		t.Fatalf("%d %+v", c, got)
	}
	p := got.Places[0]
	for path, in := range map[string]int{"runs": 1, "devices": 1, "approvals": 1, "networks": 1, "topology": 1} {
		for place, want := range map[string]int{p.ID: in, "another": 0, "": in} {
			var l struct {
				Items, Approvals, Networks []any
			}
			r.do("GET", "/api/v1/"+path+"?place="+place, nil, &l)
			if n := len(l.Items) + len(l.Approvals) + len(l.Networks); n != want {
				t.Errorf("%s in %q: %d", path, place, n)
			}
		}
	}
	net := p.Networks[0].ID
	for _, x := range []struct {
		method, path string
		body         any
		want         int
	}{
		{"PUT", "/places/" + p.ID, map[string]string{"name": "Head office"}, 204}, {"PUT", "/places/" + p.ID, map[string]string{"name": " "}, 400},
		{"PUT", "/places/absent", map[string]string{"name": "X"}, 404}, {"DELETE", "/places/" + p.ID, nil, 400},
		{"PUT", "/networks/" + net + "/place", map[string]string{"name": "Annex"}, 204}, {"PUT", "/networks/" + net + "/place", map[string]string{"id": "absent"}, 404},
		{"PUT", "/networks/" + net + "/place", map[string]string{}, 400}, {"PUT", "/runs/absent/place", map[string]string{"id": "x"}, 404},
	} {
		if w := r.raw(x.method, "/api/v1"+x.path, x.body, r.login); w.Code != x.want {
			t.Errorf("%s %s %v: %d %s", x.method, x.path, x.body, w.Code, w.Body)
		}
	}
	r.do("GET", "/api/v1/places", nil, &got)
	if len(got.Places) != 1 || got.Places[0].Name != "Annex" {
		t.Errorf("%+v", got.Places)
	}
}

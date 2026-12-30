// Package report renders evidence for people and other programs. Reports hold
// text only: no scripts, no links and nothing loaded from anywhere.
package report

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
)

// Format is an output format.
type Format string

// Formats.
const (
	JSON Format = "json"
	CSV  Format = "csv"
	HTML Format = "html"
)

// Disclosure says what a report may reveal beyond ports, protocols and
// findings.
type Disclosure struct {
	Addresses bool // IP and hardware addresses, host names, interfaces
	Names     bool // scope names, page titles, applications, owners
}

// Render writes the report. It removes recognised secrets once more, whatever
// was stored.
func Render(ctx context.Context, w io.Writer, f Format, r model.Report) error {
	r, err := clone(r)
	if err != nil {
		return err
	}
	scrub(&r)
	switch f {
	case JSON:
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(r)
	case CSV:
		return writeCSV(ctx, w, r)
	case HTML:
		return page.Execute(w, r)
	}
	return fmt.Errorf("unknown report format %q; use json, csv or html", f)
}

// clone copies a report and turns missing lists into empty ones.
func clone(r model.Report) (out model.Report, err error) {
	b, err := json.Marshal(r)
	if err != nil {
		return out, err
	}
	if err = json.Unmarshal(b, &out); err != nil {
		return out, err
	}
	out.Runs = append([]model.Run{}, out.Runs...)
	out.Observations = append([]model.ReportedFact{}, out.Observations...)
	out.Findings = append([]model.Finding{}, out.Findings...)
	out.Changes = append([]model.Change{}, out.Changes...)
	out.Limitations = append([]string{}, out.Limitations...)
	return out, nil
}

func scrub(r *model.Report) {
	text := func(s ...*string) {
		for _, p := range s {
			*p, _ = sanitize.Text(*p)
		}
	}
	for i := range r.Runs {
		x := &r.Runs[i]
		text(&x.ScopeName, &x.Error, &x.Coverage.Reason)
	}
	for i := range r.Observations {
		r.Observations[i].Observation = sanitize.Observation(r.Observations[i].Observation)
	}
	for i := range r.Findings {
		text(&r.Findings[i].Title, &r.Findings[i].Evidence)
	}
	for i := range r.Changes {
		text(&r.Changes[i].Before, &r.Changes[i].After, &r.Changes[i].Detail)
	}
	for i := range r.Applications {
		a := &r.Applications[i]
		text(&a.Name, &a.Description, &a.Owner, &a.Team)
	}
}

var (
	ipv4 = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	mac  = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b`)
)

// Minimize returns a copy that reveals no more than d allows. Hosts keep
// distinct made-up names, so the report stays readable.
func Minimize(in model.Report, d Disclosure) model.Report {
	r, err := clone(in)
	if err != nil {
		return model.Report{SchemaVersion: in.SchemaVersion, GeneratedAt: in.GeneratedAt, Minimized: true, Limitations: []string{"The report could not be prepared."}}
	}
	r.Minimized = !d.Addresses || !d.Names
	if !d.Names {
		r.Applications = nil
		for i := range r.Runs {
			r.Runs[i].ScopeName = ""
		}
		for i := range r.Observations {
			if w := r.Observations[i].Web; w != nil {
				w.Title = ""
				if w.Certificate != nil {
					w.Certificate.Issuer = ""
				}
			}
		}
		for i := range r.Changes {
			if r.Changes[i].Subject == "web" { // these quote page titles
				r.Changes[i].Before, r.Changes[i].After = "", ""
			}
		}
	}
	if d.Addresses {
		return r
	}

	alias := map[string]string{}
	var known []string
	count := map[string]int{}
	// Identifiers are digests of addresses among other things, and there are
	// few enough private addresses to try them all. References stay intact.
	number := func(kind, id string) {
		if id = strings.ToLower(id); id != "" && alias[id] == "" {
			count[kind]++
			alias[id] = kind + "-" + strconv.Itoa(count[kind])
		}
	}
	learn := func(kind, s string) {
		s = strings.ToLower(s)
		if s == "" || alias[s] != "" {
			return
		}
		count[kind]++
		alias[s] = kind + "-" + strconv.Itoa(count[kind])
		known = append(known, regexp.QuoteMeta(s))
	}
	for i := range r.Runs {
		x := &r.Runs[i]
		learn("network", x.NetworkID)
		learn("interface", x.Network.Interface)
		learn("interface", x.Coverage.Interface)
		x.Network, x.Coverage.Hostnames = model.NetworkIdentity{}, nil
		x.ApprovalID, x.Coverage.ScopeDigest, x.Coverage.Vantage = "", "", ""
		for _, t := range x.Coverage.Targets {
			learn("host", t.Address)
		}
	}
	for i := range r.Observations {
		o := &r.Observations[i]
		learn("host", o.Address)
		learn("name", o.Hostname)
		o.Evidence.Vantage, o.Evidence.ScopeDigest = "", ""
		if o.Web != nil {
			o.Web.RedirectTo = ""
			if c := o.Web.Certificate; c != nil {
				for _, n := range c.Names {
					learn("name", n)
				}
				c.Names, c.Subject, c.Issuer, c.Fingerprint = nil, "", "", "" // the issuer may be the host itself
			}
		}
	}
	for _, f := range r.Findings {
		learn("host", f.Address)
		learn("name", f.Hostname)
	}
	for _, c := range r.Changes {
		learn("host", c.Address)
		learn("name", c.Hostname)
	}
	for _, o := range r.Observations {
		number("observation", o.ID)
	}
	for _, c := range r.Changes {
		number("change", c.ID)
	}
	for _, f := range r.Findings {
		number("finding", f.ID)
		number("device", f.DeviceID)
		learn("network", f.NetworkID)
	}
	for _, a := range r.Applications {
		for _, l := range a.Links {
			number("endpoint", l.EndpointID)
		}
	}
	// Longer names first, so that one is not replaced as a part of another.
	slices.SortFunc(known, func(a, b string) int { return len(b) - len(a) })
	var names *regexp.Regexp
	if len(known) > 0 {
		names = regexp.MustCompile(`(?i)(^|[^\w.-])(` + strings.Join(known, "|") + `)`)
	}
	walk(reflect.ValueOf(&r).Elem(), func(s string) string {
		if a := alias[strings.ToLower(s)]; a != "" {
			return a
		}
		if names != nil {
			s = names.ReplaceAllStringFunc(s, func(m string) string {
				p := names.FindStringSubmatch(m)
				return p[1] + alias[strings.ToLower(p[2])]
			})
		}
		s = mac.ReplaceAllString(s, "[hardware address]")
		return ipv4.ReplaceAllString(s, "[address]")
	})
	return r
}

// walk applies f to every string a value holds.
func walk(v reflect.Value, f func(string) string) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(f(v.String()))
		}
	case reflect.Pointer:
		if !v.IsNil() {
			walk(v.Elem(), f)
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			return
		}
		for i := range v.NumField() {
			walk(v.Field(i), f)
		}
	case reflect.Slice:
		for i := range v.Len() {
			walk(v.Index(i), f)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			if e := v.MapIndex(k); e.Kind() == reflect.String {
				v.SetMapIndex(k, reflect.ValueOf(f(e.String())).Convert(e.Type()))
			}
		}
	}
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func ports(p []uint16) string {
	return strings.Join(strings.Fields(strings.Trim(fmt.Sprint(p), "[]")), " ")
}

// detail describes an observation in one line.
func detail(o model.Observation) string {
	var d []string
	add := func(k, v string) {
		if v != "" {
			d = append(d, k+" "+v)
		}
	}
	add("hardware address", o.MAC)
	if s := o.Service; s != nil {
		add("", strings.TrimSpace(s.Product+" "+s.Version))
		add("basis:", s.Basis)
	}
	if w := o.Web; w != nil {
		add(w.Scheme+" status", strconv.Itoa(w.Status))
		add("title:", w.Title)
		add("server:", w.Headers["server"])
		add("redirects to", w.RedirectTo)
		add("technologies:", strings.Join(w.Technologies, ", "))
		if c := w.Certificate; c != nil {
			add("certificate valid until", stamp(c.NotAfter))
			add("subject", c.Subject)
			add("issuer", c.Issuer)
			add("certificate is", c.ValidationDetail)
		}
	}
	return strings.TrimSpace(strings.Join(d, "; "))
}

func name(o model.Observation) string {
	if o.Service != nil {
		return o.Service.Name
	}
	return string(o.Kind)
}

func state(o model.Observation) string {
	if o.Kind == model.KindHost {
		return string(o.Host)
	}
	return string(o.State)
}

func confidence(o model.Observation) string {
	if o.Service != nil {
		return string(o.Service.Confidence)
	}
	return string(o.Evidence.Confidence)
}

func port(p uint16) string {
	if p == 0 {
		return ""
	}
	return strconv.Itoa(int(p))
}

func writeCSV(ctx context.Context, w io.Writer, r model.Report) error {
	c := csv.NewWriter(w)
	row := func(cells ...string) {
		for i := range cells {
			cells[i] = sanitize.CSVCell(sanitize.Terminal(cells[i]))
		}
		_ = c.Write(cells) // kept by the writer and returned at the end
	}
	row("record", "run", "address", "port", "protocol", "hostname", "state", "name", "detail", "confidence", "method", "time", "limitation")
	row("report", "", "", "", "", "", "", r.Generator, fmt.Sprintf("schema %d, minimized: %v", r.SchemaVersion, r.Minimized), "", "", stamp(r.GeneratedAt), "")
	for _, x := range r.Runs {
		cov := x.Coverage
		row("run", x.ID, "", ports(cov.Ports), "", "", string(x.State), x.ScopeName,
			fmt.Sprintf("%s, profile %s, %d of %d planned attempts, started %s", x.Source, x.Profile, cov.Attempted, cov.Planned, stamp(x.StartedAt)), "", fmt.Sprint(cov.Methods), stamp(x.FinishedAt), cov.Reason)
		for _, t := range cov.Targets {
			row("coverage", x.ID, t.Address, "", "", "", string(t.Host), "", fmt.Sprintf("open: %s; refused: %s; no answer: %s; untested: %s", ports(t.Open), ports(t.Closed), ports(t.NoResponse), ports(t.Untested)), "", "", "", "")
		}
	}
	for _, f := range r.Observations {
		o := f.Observation
		row("observation", f.RunID, o.Address, port(o.Port), o.Protocol, o.Hostname, state(o), name(o), detail(o), confidence(o), string(o.Evidence.Method), stamp(o.Evidence.ObservedAt), o.Evidence.Note)
	}
	for _, f := range r.Findings {
		row("finding", f.RunID, f.Address, port(f.Port), "", f.Hostname, string(f.Level), f.Title, f.Evidence+" "+f.Recommendation, string(f.Confidence), fmt.Sprintf("%s revision %d", f.Rule, f.RuleRevision), stamp(f.ObservedAt), f.Limitation)
	}
	for _, x := range r.Changes {
		row("change", x.AfterRunID, x.Address, port(x.Port), "", x.Hostname, string(x.Kind), x.Subject, fmt.Sprintf("%s (before: %s; after: %s)", x.Detail, x.Before, x.After), "", "", stamp(x.DetectedAt), "")
	}
	for _, a := range r.Applications {
		row("application", "", "", "", "", "", "", a.Name, fmt.Sprintf("owner: %s; team: %s; %s", a.Owner, a.Team, a.Description), string(model.ConfidenceUser), "", stamp(a.UpdatedAt), "")
	}
	for _, l := range r.Limitations {
		row("limitation", "", "", "", "", "", "", "", l, "", "", "", "")
	}
	c.Flush()
	if err := c.Error(); err != nil {
		return err
	}
	return ctx.Err()
}

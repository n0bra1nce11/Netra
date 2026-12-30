package report

import (
	"cmp"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/n0bra1nce11/Netra/internal/model"
)

var (
	ipv4 = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
	mac  = regexp.MustCompile(`(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}`)
	ipv6 = regexp.MustCompile(`(?i)[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*`)
	// word is anything that can be an address, a host name or an identifier.
	word = regexp.MustCompile(`[\w-]+(?:\.[\w-]+)*`)

	version = regexp.MustCompile(`^v?\d{1,5}(?:\.\d{1,5}){0,3}(?:[a-z]{1,2}\d{0,3})?$`)
	service = regexp.MustCompile(`^[a-z0-9][a-z0-9/+-]{0,31}$`)
)

// products are the names of software a report may give when it hides names.
// Everything else a server says about itself could name its owner or host.
var products = func() map[string]string {
	m := map[string]string{}
	for _, p := range strings.Split("Apache|Apache httpd|Apache Tomcat|Apache-Coyote|nginx|OpenResty|Microsoft-IIS|Microsoft-HTTPAPI|Caddy|lighttpd|Jetty|Tomcat|gunicorn|uvicorn|hypercorn|Werkzeug|Python|SimpleHTTP|BaseHTTP|WSGIServer|CherryPy|TornadoServer|Kestrel|Cowboy|Traefik|envoy|HAProxy|Varnish|Express|PHP|ASP.NET|Next.js|Nuxt|Node.js|OpenSSL|"+
		"OpenSSH|Dropbear|dropbear|vsftpd|ProFTPD|Pure-FTPd|FileZilla|Postfix|Exim|Sendmail|Dovecot|MySQL|MariaDB|PostgreSQL|Redis|MongoDB|Memcached|RabbitMQ|Mosquitto|Samba|Docker|Kubernetes|"+
		"Grafana|Jenkins|GitLab|Gitea|Prometheus|Kibana|Elasticsearch|Portainer|phpMyAdmin|pgAdmin|Adminer|SonarQube|Swagger UI|Vite|Vite (development server)|WordPress|Drupal|Joomla|MediaWiki|DokuWiki|Nextcloud|Keycloak|MinIO|Nexus|Artifactory|Hugo|Jekyll", "|") {
		m[strings.ToLower(p)] = p
	}
	return m
}()

// known keeps the names and versions of well-known software in a text.
func known(s string) string {
	if p := products[strings.ToLower(strings.TrimSpace(s))]; p != "" {
		return p
	}
	var out []string
	for _, f := range strings.Fields(s) {
		name, v, _ := strings.Cut(f, "/")
		if p := products[strings.ToLower(name)]; p != "" {
			if version.MatchString(v) {
				p += "/" + v
			}
			out = append(out, p)
		} else if len(out) > 0 && version.MatchString(f) {
			out = append(out, f)
		}
	}
	return strings.Join(out, " ")
}

func knownHint(h *model.ServiceHint) {
	if h == nil {
		return
	}
	h.Product = known(h.Product)
	if h.Product == "" || !version.MatchString(h.Version) {
		h.Version = ""
	}
	if !service.MatchString(h.Name) {
		h.Name = "other"
	}
}

// Minimize returns a copy that reveals no more than d allows. Hosts get
// made-up names in a random order, so that neither the names nor the order of
// rows say which address is which. The names differ from report to report.
func Minimize(in model.Report, d Disclosure) model.Report {
	r, err := clone(in)
	if err != nil {
		return model.Report{SchemaVersion: in.SchemaVersion, GeneratedAt: in.GeneratedAt, Minimized: true, Limitations: []string{"The report could not be prepared."}}
	}
	if d.Addresses && d.Names {
		return r
	}
	r.Minimized = true
	limitText(&r, d)
	if !d.Addresses {
		hideHosts(&r)
	}
	return r
}

// limitText removes everything that quotes a page, a service or the user,
// except what is known to be harmless. New fields that quote something belong
// here.
func limitText(r *model.Report, d Disclosure) {
	for i := range r.Observations {
		o := &r.Observations[i]
		knownHint(o.Service)
		w := o.Web
		if w == nil {
			continue
		}
		headers := map[string]string{}
		for _, k := range []string{"server", "x-powered-by"} {
			if v := known(w.Headers[k]); v != "" {
				headers[k] = v
			}
		}
		w.Headers = headers
		tech := []string{}
		for _, t := range w.Technologies {
			if t = known(t); t != "" {
				tech = append(tech, t)
			}
		}
		w.Technologies = tech
		if !d.Names {
			w.Title = ""
			if c := w.Certificate; c != nil {
				c.Issuer, c.Fingerprint = "", ""
			}
		}
	}
	// The texts before and after quote what the services said; the details are
	// Netra's own words.
	for i := range r.Changes {
		c := &r.Changes[i]
		if c.Subject == "web" || c.Subject == "service" {
			c.Before, c.After = "", ""
		}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		switch f.Rule {
		case "baseline-deviation":
			f.Evidence, _, _ = strings.Cut(f.Evidence, " (baseline: ")
		case "new-service", "new-host":
			f.Evidence = "It answered and did not in the earlier run."
		case "admin-or-development-page":
			f.Evidence = "The page describes itself as such a tool."
		}
	}
	if d.Names {
		return
	}
	r.Applications = nil
	for i := range r.Runs {
		r.Runs[i].ScopeName = ""
	}
}

// hideHosts replaces everything that says which hosts and networks these are.
func hideHosts(r *model.Report) {
	alias, count, place := map[string]string{}, map[string]int{}, map[string]int{}
	learn := func(kind string, names ...string) {
		names = slices.Clone(names)
		slices.Sort(names)
		names = slices.Compact(names)
		rand.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
		for _, s := range names {
			if s = strings.ToLower(s); s != "" && alias[s] == "" {
				count[kind]++
				alias[s], place[s] = kind+"-"+strconv.Itoa(count[kind]), count[kind]
			}
		}
	}
	at := map[string]model.Run{}
	var hosts, names, networks, interfaces []string
	for i := range r.Runs {
		x := &r.Runs[i]
		at[x.ID] = *x
		networks = append(networks, x.NetworkID, x.Coverage.NetworkID)
		interfaces = append(interfaces, x.Network.Interface, x.Coverage.Interface)
		for _, h := range x.Coverage.Hostnames {
			names = append(names, h.Name)
		}
		x.Network, x.Coverage.Hostnames = model.NetworkIdentity{}, nil
		x.ApprovalID, x.Coverage.ScopeDigest, x.Coverage.Vantage = "", "", ""
		for _, t := range x.Coverage.Targets {
			hosts = append(hosts, t.Address)
		}
	}
	for i := range r.Observations {
		o := &r.Observations[i]
		hosts, names = append(hosts, o.Address), append(names, o.Hostname)
		o.Evidence.Vantage, o.Evidence.ScopeDigest = "", ""
		// Scans go through the addresses in order, so times would tell it.
		if x, ok := at[o.RunID]; ok {
			o.Evidence.ObservedAt = x.FinishedAt
		}
		if o.Web != nil {
			o.Web.RedirectTo = ""
			if c := o.Web.Certificate; c != nil {
				names = append(names, c.Names...)
				names = append(names, word.FindAllString(c.Subject, -1)...)
				c.Names, c.Subject, c.Issuer, c.Fingerprint = nil, "", "", "" // the issuer may be the host itself
			}
		}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		hosts, names, networks = append(hosts, f.Address), append(names, f.Hostname), append(networks, f.NetworkID)
		if x, ok := at[f.RunID]; ok {
			f.ObservedAt = x.FinishedAt
		}
	}
	for _, c := range r.Changes {
		hosts, names, networks = append(hosts, c.Address), append(names, c.Hostname), append(networks, c.NetworkID)
	}
	learn("host", hosts...)
	learn("name", slices.DeleteFunc(names, func(s string) bool { return !strings.Contains(s, ".") && len(s) < 3 })...)
	learn("network", networks...)
	learn("interface", interfaces...)

	host := func(s string) int { return place[strings.ToLower(s)] }
	for i := range r.Runs {
		slices.SortStableFunc(r.Runs[i].Coverage.Targets, func(a, b model.TargetCoverage) int { return cmp.Compare(host(a.Address), host(b.Address)) })
	}
	slices.SortStableFunc(r.Observations, func(a, b model.ReportedFact) int {
		return cmp.Or(at[a.RunID].StartedAt.Compare(at[b.RunID].StartedAt), cmp.Compare(host(a.Address), host(b.Address)), cmp.Compare(a.Port, b.Port))
	})
	slices.SortStableFunc(r.Findings, func(a, b model.Finding) int {
		return cmp.Or(at[a.RunID].StartedAt.Compare(at[b.RunID].StartedAt), cmp.Compare(a.Rule, b.Rule), cmp.Compare(host(a.Address), host(b.Address)), cmp.Compare(a.Port, b.Port))
	})
	slices.SortStableFunc(r.Changes, func(a, b model.Change) int {
		return cmp.Or(a.DetectedAt.Compare(b.DetectedAt), cmp.Compare(host(a.Address), host(b.Address)), cmp.Compare(a.Port, b.Port))
	})

	// Identifiers are digests of addresses among other things, and there are
	// few enough private addresses to try them all. They are numbered in the
	// order the rows have now.
	number := func(kind, id string) string {
		if id == "" {
			return ""
		}
		if alias[id] == "" {
			count[kind]++
			alias[id] = kind + "-" + strconv.Itoa(count[kind])
		}
		return alias[id]
	}
	for i := range r.Observations {
		r.Observations[i].ID = number("observation", r.Observations[i].ID)
	}
	for i := range r.Changes {
		r.Changes[i].ID = number("change", r.Changes[i].ID)
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		f.ID, f.DeviceID = number("finding", f.ID), number("device", f.DeviceID)
		// Evidence that is not in the report has no number to refer to.
		f.EvidenceIDs = slices.DeleteFunc(f.EvidenceIDs, func(id string) bool { return alias[id] == "" })
		for k, id := range f.EvidenceIDs {
			f.EvidenceIDs[k] = alias[id]
		}
	}
	for i := range r.Applications {
		for k := range r.Applications[i].Links {
			l := &r.Applications[i].Links[k]
			l.EndpointID = number("endpoint", l.EndpointID)
		}
	}
	walk(reflect.ValueOf(r).Elem(), func(s string) string {
		s = word.ReplaceAllStringFunc(s, func(w string) string { return cmp.Or(alias[strings.ToLower(w)], w) })
		s = mac.ReplaceAllString(s, "[hardware address]")
		s = ipv6.ReplaceAllStringFunc(s, func(x string) string {
			if _, err := netip.ParseAddr(strings.TrimRight(x, ":.")); err != nil {
				if _, err := netip.ParseAddr(x); err != nil {
					return x
				}
			}
			return "[address]"
		})
		return ipv4.ReplaceAllString(s, "[address]")
	})
}

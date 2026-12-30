package report

import (
	"cmp"
	"maps"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/n0bra1nce11/Netra/internal/model"
)

var (
	ipv4 = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
	mac  = regexp.MustCompile(`(?i)[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|\b[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}\b`)
	ipv6 = regexp.MustCompile(`(?i)[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*`)
	// word is anything that can be an address, a host name or an identifier.
	word = regexp.MustCompile(`[\pL\pN_-]+(?:\.[\pL\pN_-]+)*`)

	version = regexp.MustCompile(`^v?\d{1,5}(?:\.\d{1,5}){0,3}(?:[a-z]{1,2}\d{0,3})?$`)
)

// products are the names of software a report may give when it hides names.
// Everything else a server says about itself could name its owner or host.
var products = func() map[string]string {
	m := map[string]string{}
	for _, p := range strings.Split("Apache|Apache httpd|Apache Tomcat|Apache-Coyote|nginx|OpenResty|Microsoft-IIS|Microsoft-HTTPAPI|Caddy|lighttpd|Jetty|Tomcat|gunicorn|uvicorn|hypercorn|Werkzeug|Python|SimpleHTTP|BaseHTTP|WSGIServer|CherryPy|TornadoServer|Kestrel|Cowboy|Traefik|envoy|HAProxy|Varnish|Express|PHP|ASP.NET|Next.js|Nuxt|Node.js|OpenSSL|"+
		"OpenSSH|Dropbear|dropbear|vsftpd|ProFTPD|Pure-FTPd|FileZilla|Postfix|Exim|Sendmail|Dovecot|MySQL|MariaDB|PostgreSQL|Redis|MongoDB|Memcached|RabbitMQ|Mosquitto|Samba|Docker|Kubernetes|"+
		"Grafana|Jenkins|GitLab|Gitea|Prometheus|Kibana|Elasticsearch|Portainer|phpMyAdmin|pgAdmin|Adminer|SonarQube|Swagger UI|Vite|Vite (development server)|WordPress|Drupal|Joomla|MediaWiki|DokuWiki|Nextcloud|Keycloak|MinIO|Nexus|Artifactory|Hugo|Jekyll|"+
		"Apache HTTP Server|Werkzeug (development server)|Python http.server (development server)|Microsoft IIS|Microsoft IIS httpd|Microsoft HTTPAPI httpd|Apache Tomcat/Coyote JSP engine|Golang net/http server|Node.js Express framework|MySQL Community Server|PostgreSQL DB|Redis key-value store|Samba smbd|Dovecot imapd|Postfix smtpd|Exim smtpd|ISC BIND|dnsmasq|CUPS|OpenBSD|lighttpd|Microsoft ESMTP MAIL Service|Microsoft FTP Service|FileZilla Server|OpenSMTPD|Haraka|Jetty httpd", "|") {
		m[strings.ToLower(p)] = p
	}
	return m
}()

// services are the names a service may keep. An imported file can hold any.
var services = strings.Fields("afp ajp13 amqp cassandra dns docker domain elasticsearch epmd etcd ftp ftps git http http-alt http-proxy https https-alt imap imaps ipp irc jdwp kafka kerberos kerberos-sec kubernetes ldap ldaps " +
	"memcached microsoft-ds mongodb mqtt mqtts ms-sql-s ms-wbt-server msrpc mssql mysql netbios netbios-ssn nfs ntp oracle oracle-tns pop3 pop3s postgresql ppp printer prometheus rabbitmq rdp redis rpcbind rsync rtsp sip smb smtp smtps socks5 ssh ssl submission " +
	"svn telnet tls tcpwrapped unknown vnc winrm x11 xmpp zookeeper")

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
	if h.Name != "" && h.Name != "printer or exporter" && !slices.Contains(services, h.Name) {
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
			if u, err := url.Parse(w.RedirectTo); err == nil && u.Host != "" {
				w.RedirectTo = u.Scheme + "://" + u.Host + "/" // a path can say anything
			} else {
				w.RedirectTo = ""
			}
			if c := w.Certificate; c != nil {
				c.Issuer, c.Fingerprint = "", ""
				if !hostLike(c.Subject) {
					c.Subject = ""
				}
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
		if p := &r.Runs[i].Profile; *p != "" && !slices.Contains([]string{"standard", "web", "quick", "nmap import"}, *p) {
			*p = "custom" // programs can give a profile any name
		}
	}
}

// hostLike tells the names of hosts from other words.
func hostLike(s string) bool { return strings.Contains(s, ".") && word.FindString(s) == s }

// hideHosts replaces everything that says which hosts and networks these are.
func hideHosts(r *model.Report) {
	count := map[string]int{}
	type table map[string]string // the made-up name by the real one
	place := map[string]int{}    // of an address, in the order of made-up names
	learn := func(kind string, names ...string) table {
		t := table{}
		for i, s := range names {
			names[i] = strings.ToLower(s)
		}
		slices.Sort(names)
		names = slices.Compact(names)
		rand.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
		for _, s := range names {
			if s != "" {
				count[kind]++
				t[s] = kind + "-" + strconv.Itoa(count[kind])
				if kind == "host" {
					place[s] = count[kind]
				}
			}
		}
		return t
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
				if x := word.FindAllString(c.Subject, -1); len(x) == 1 {
					names = append(names, x...) // a single word names the host
				} else {
					names = append(names, slices.DeleteFunc(x, func(s string) bool { return !hostLike(s) })...)
				}
				// The exact times would find a public certificate in its register.
				c.NotBefore, c.NotAfter = c.NotBefore.Truncate(24*time.Hour), c.NotAfter.Truncate(24*time.Hour)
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
	hostNames, nameNames := learn("host", hosts...), learn("name", names...)
	networkNames, interfaceNames := learn("network", networks...), learn("interface", interfaces...)

	// Fields that hold a name get its replacement, whatever form it has.
	set := func(t table, fields ...*string) {
		for _, f := range fields {
			if *f != "" {
				*f = cmp.Or(t[strings.ToLower(*f)], "hidden")
			}
		}
	}
	// Texts are searched for names. What Netra words itself quotes full host
	// names at most, and must not change because a host is called "web". Pages
	// often use the first part of their name. The words of the user stay as they
	// are except for whole names.
	labels := table{}
	for s, a := range nameNames {
		if first, _, more := strings.Cut(s, "."); more && len(first) > 2 {
			labels[first] = a
		}
	}
	replace := func(use func(string) string, fields ...*string) {
		for _, f := range fields {
			*f = word.ReplaceAllStringFunc(*f, func(w string) string {
				l := strings.ToLower(w)
				return cmp.Or(hostNames[l], use(l), w)
			})
		}
	}
	own := func(w string) string {
		if hostLike(w) {
			return nameNames[w]
		}
		return ""
	}
	quoted := func(w string) string {
		if len(w) < 3 {
			return ""
		}
		return cmp.Or(nameNames[w], labels[w])
	}
	user := func(w string) string {
		if len(w) < 3 {
			return ""
		}
		return nameNames[w]
	}
	reason := func(w string) string { return nameNames[w] }
	for i := range r.Runs {
		x := &r.Runs[i]
		set(networkNames, &x.NetworkID, &x.Coverage.NetworkID)
		set(interfaceNames, &x.Coverage.Interface)
		for _, f := range []*string{&x.Error, &x.Coverage.Reason} {
			*f = replaceNames(*f, interfaceNames)
			replace(reason, f)
		}
		replace(user, &x.ScopeName, &x.Profile)
	}
	for i := range r.Observations {
		o := &r.Observations[i]
		set(nameNames, &o.Hostname)
		replace(own, &o.Evidence.Note)
		if o.Service != nil {
			replace(own, &o.Service.Basis)
		}
		if o.Web != nil {
			replace(quoted, &o.Web.Title)
		}
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		set(nameNames, &f.Hostname)
		set(networkNames, &f.NetworkID)
		if f.Rule == "incomplete-coverage" { // it repeats the reason of the run
			f.Evidence = replaceNames(f.Evidence, interfaceNames)
			replace(reason, &f.Evidence)
		} else {
			replace(own, &f.Evidence)
		}
	}
	for i := range r.Changes {
		c := &r.Changes[i]
		set(nameNames, &c.Hostname)
		set(networkNames, &c.NetworkID)
		replace(own, &c.Before, &c.After, &c.Detail)
	}
	for i := range r.Applications {
		a := &r.Applications[i]
		replace(user, &a.Name, &a.Description, &a.Owner, &a.Team)
		for k := range a.Tags {
			replace(user, &a.Tags[k])
		}
		for k := range a.Links {
			replace(user, &a.Links[k].Environment)
		}
	}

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
	alias := map[string]string{}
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
	for i := range r.Runs {
		for k := range r.Runs[i].Coverage.Targets {
			set(hostNames, &r.Runs[i].Coverage.Targets[k].Address)
		}
	}
	for i := range r.Observations {
		set(hostNames, &r.Observations[i].Address)
	}
	for i := range r.Findings {
		set(hostNames, &r.Findings[i].Address)
	}
	for i := range r.Changes {
		set(hostNames, &r.Changes[i].Address)
	}
	// Whatever else looks like an address goes, wherever it is.
	walk(reflect.ValueOf(r).Elem(), func(s string) string {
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

// replaceNames replaces names that may hold any character, longest first,
// where they stand alone.
func replaceNames(s string, t map[string]string) string {
	names := slices.SortedFunc(maps.Keys(t), func(a, b string) int { return cmp.Or(len(b)-len(a), cmp.Compare(a, b)) })
	if len(names) == 0 {
		return s
	}
	for i, n := range names {
		names[i] = regexp.QuoteMeta(n)
	}
	part := func(r rune) bool { return r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r) }
	var out strings.Builder
	last := 0
	for _, m := range regexp.MustCompile("(?i)"+strings.Join(names, "|")).FindAllStringIndex(s, -1) {
		before, _ := utf8.DecodeLastRuneInString(s[:m[0]])
		after, _ := utf8.DecodeRuneInString(s[m[1]:])
		if m[0] > 0 && part(before) || m[1] < len(s) && part(after) {
			continue
		}
		out.WriteString(s[last:m[0]])
		out.WriteString(t[strings.ToLower(s[m[0]:m[1]])])
		last = m[1]
	}
	return out.String() + s[last:]
}

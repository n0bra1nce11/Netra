// Package sanitize removes secrets before anything is stored, and encodes
// untrusted text for the place it is shown. Redaction is best effort: it
// recognises known shapes and cannot recognise every secret.
package sanitize

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// MaxField is the longest metadata value kept, in bytes.
const MaxField = 256

// Mark replaces removed text.
const Mark = model.RedactionMark

// allowed lists the metadata Netra keeps. Everything else is dropped.
var allowed = map[string]bool{
	"server": true, "x-powered-by": true, "content-type": true, "title": true, "location": true,
	"www-authenticate": true, "generator": true, "certificate": true, "version": true, "product": true,
	"error": true, "note": true, "label": true,
}

var secrets = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]*-----.*`),
	regexp.MustCompile(`(?i)\b(?:proxy-)?authorization\b.*`),
	regexp.MustCompile(`(?i)\b(?:set-)?cookie\s*[:=].*`),
	regexp.MustCompile(`(?i)\b(?:bearer|basic|digest|negotiate|ntlm)\s+[A-Za-z0-9._~+/=-]{6,}`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?`),
	regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b`),
	regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_|glpat-|xox[abprs]-|sk-|sk_live_|rk_live_|AIza)[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)[\w.-]*(?:pass(?:w(?:or)?d|phrase)?|pwd|secret|token|api[ _-]?key|access[ _-]?key|private[ _-]?key|session(?:[_-]?id)?|sid|csrf|xsrf|credential|auth)[\w.-]*["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s;&]+)`),
	regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/@]*@`),
	regexp.MustCompile(`[?#][^\s]*=[^\s]*`),
	regexp.MustCompile(`\b[A-Fa-f0-9]{32,}\b`),
	regexp.MustCompile(`\b[A-Za-z0-9+/_-]{40,}={0,2}`),
}

// plain drops control and invisible characters, which could otherwise hide a
// secret from the patterns or disturb a display, and collapses space.
func plain(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r):
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const dots = "…"
	n -= len(dots)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + dots
}

// Text removes recognised secrets from free text and bounds it.
func Text(s string) (string, bool) {
	// Bounding the input bounds the matching. The cut comes after invisible
	// text is gone and lies far beyond what is kept, so a secret cannot be
	// split into the kept part.
	s = plain(s)
	if len(s) > 64*MaxField {
		s = strings.ToValidUTF8(s[:64*MaxField], "")
	}
	redacted := false
	for _, re := range secrets {
		if re.MatchString(s) {
			s, redacted = re.ReplaceAllString(s, Mark), true
		}
	}
	return truncate(s, MaxField), redacted
}

// RedactMetadata returns the part of a metadata value that may be stored, and
// whether anything was removed. Keys are header names or Netra field names; a
// key that is not on the allowlist yields nothing.
func RedactMetadata(key, value string) (string, bool) {
	key = strings.ToLower(key)
	if !allowed[key] {
		return "", true
	}
	switch key {
	case "location":
		return location(value)
	case "www-authenticate":
		scheme, rest, _ := strings.Cut(plain(value), " ")
		switch strings.ToLower(scheme) {
		case "basic", "bearer", "digest", "negotiate", "ntlm":
			return scheme, rest != ""
		}
		return "", true
	}
	return Text(value)
}

func cutAny(s, chars string) (before, after string, found bool) {
	if i := strings.IndexAny(s, chars); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

// location keeps scheme, host and path of a redirect.
func location(v string) (string, bool) {
	if len(v) > 8192 {
		return "", true
	}
	u, err := url.Parse(plain(v))
	if err != nil || u.Opaque != "" || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
		return "", true
	}
	cut := u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery
	// An escaped query is still a query, and path parameters can carry a
	// session.
	if p, _, ok := cutAny(u.Path, "?#;"); ok {
		u.Path, u.RawPath, cut = p, "", true
	}
	s, more := Text((&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String())
	return s, cut || more
}

func plainName(s string) bool {
	return len(s) <= 253 && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-')
	})
}

// Observation applies the privacy rules to every text field. Storage calls it
// again, whatever the source of the observation.
func Observation(o model.Observation) model.Observation {
	red := o.Evidence.Redacted
	clean := func(key, s string) string {
		if s == "" {
			return ""
		}
		v, r := RedactMetadata(key, s)
		red = red || r
		return v
	}
	o.Evidence.Note = clean("note", o.Evidence.Note)
	// A name in a live result is one the user entered and policy checked, and
	// two long names must not become the same one.
	if o.Evidence.Source != model.SourceNative || !plainName(o.Hostname) {
		o.Hostname = clean("note", o.Hostname)
	}
	if o.Service != nil {
		s := *o.Service
		s.Name, s.Product, s.Version, s.Basis = clean("product", s.Name), clean("product", s.Product), clean("version", s.Version), clean("note", s.Basis)
		o.Service = &s
	}
	if o.Web != nil {
		w := *o.Web
		w.Title, w.RedirectTo = clean("title", w.Title), clean("location", w.RedirectTo)
		if w.Headers != nil {
			h := make(map[string]string, len(w.Headers))
			for k, v := range w.Headers {
				if v = clean(k, v); v != "" {
					h[strings.ToLower(k)] = v
				}
			}
			w.Headers = h
		}
		tech := make([]string, 0, len(w.Technologies))
		for _, t := range w.Technologies {
			tech = append(tech, clean("product", t))
		}
		w.Technologies = tech
		if w.Certificate != nil {
			c := *w.Certificate
			c.Subject, c.Issuer, c.ValidationDetail = clean("certificate", c.Subject), clean("certificate", c.Issuer), clean("note", c.ValidationDetail)
			names := make([]string, 0, len(c.Names))
			for _, n := range c.Names {
				names = append(names, clean("certificate", n))
			}
			c.Names = names
			w.Certificate = &c
		}
		o.Web = &w
	}
	o.Evidence.Redacted = red
	return o
}

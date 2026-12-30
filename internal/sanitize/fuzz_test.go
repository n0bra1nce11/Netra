package sanitize

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// Free text from the network comes out bounded, printable and without a
// secret in a shape that is recognised.
func FuzzText(f *testing.F) {
	f.Add("Build board", " ")
	f.Add("\x1b[31mtitle\u202e", "&")
	f.Add("a\xffb \U000e0041", ";")
	f.Fuzz(func(t *testing.T, before, after string) {
		const secret = "SYNTHETICs3cr3tVALUE"
		in := before + " token=" + secret
		if after != "" && (after[0] == ' ' || after[0] == ';' || after[0] == '&') {
			in += after
		}
		for _, k := range []string{"title", "server", "location", "certificate", "www-authenticate"} {
			out, _ := RedactMetadata(k, in)
			if len(out) > MaxField || !utf8.ValidString(out) {
				t.Fatalf("%s: %q", k, out)
			}
			if strings.ContainsFunc(out, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
				t.Fatalf("%s: control characters in %q", k, out)
			}
			if strings.Contains(out, secret) {
				t.Fatalf("%s: %q keeps the secret of %q", k, out, in)
			}
		}
	})
}

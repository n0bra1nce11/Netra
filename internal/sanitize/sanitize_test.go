package sanitize

import (
	"strings"
	"testing"
	"unicode/utf8"
)

const secret = "SYNTHETICs3cr3tVALUE"

func TestSensitiveMetadata(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlc2lnbmF0dXJl"
	cases := []struct{ key, in, want string }{
		{"server", "nginx/1.25.3", "nginx/1.25.3"},
		{"title", "Welcome to Grafana", "Welcome to Grafana"},
		{"title", "Reset password", "Reset password"},
		{"location", "https://app.example.test/login?token=" + secret + "#" + secret, "https://app.example.test/login"},
		{"location", "https://user:" + secret + "@app.example.test/x", "https://app.example.test/x"},
		{"location", "/login?next=" + secret, "/login"},
		{"location", "/cb%3Fcode=" + secret, "/cb"},
		{"location", "/cb;jsessionid=" + secret, "/cb"},
		{"location", "javascript:alert(1)", ""},
		{"www-authenticate", `Basic realm="` + secret + `"`, "Basic"},
		{"www-authenticate", "Bearer " + secret, "Bearer"},
	}
	for _, c := range cases {
		got, _ := RedactMetadata(c.key, c.in)
		if got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.key, c.in, got, c.want)
		}
	}
	for _, in := range []string{
		"Bearer " + secret, "token=" + secret, "password: " + secret, "api_key=" + secret, "Authorization: Basic " + secret,
		"see https://h.test/?q=" + secret, "https://u:" + secret + "@h.test/", jwt, "AKIAIOSFODNN7EXAMPLE",
		"ghp_abcdefghijklmnopqrstuvwxyz0123456789", "sessionid=" + secret, "PASSWORD = \"" + secret + "\"",
		"-----BEGIN PRIVATE KEY----- " + secret, "DB_PASS=" + secret, "pass: " + secret, "api key: " + secret, "password=ab," + secret, strings.Repeat(" ", 70000) + "token=" + secret,
		"to\u200bken=" + secret, "pass\x00word=" + secret,
	} {
		got, redacted := RedactMetadata("title", in)
		if !redacted || strings.Contains(got, secret) || strings.Contains(got, jwt) || strings.Contains(got, "AKIAIOSF") || strings.Contains(got, "ghp_abc") {
			t.Errorf("%q: got %q, redacted %v", in, got, redacted)
		}
	}
	for _, key := range []string{"set-cookie", "cookie", "authorization", "x-custom", "proxy-authorization"} {
		if got, red := RedactMetadata(key, "x"); got != "" || !red {
			t.Errorf("header %q is not on the allowlist but gave %q", key, got)
		}
	}
	if got, _ := RedactMetadata("title", strings.Repeat("é", 5000)); len(got) > MaxField || !utf8.ValidString(got) {
		t.Errorf("not bounded: %d bytes", len(got))
	}
}

func TestTerminalControlAndCSV(t *testing.T) {
	hostile := "a\x1b[2J\x1b]0;x\x07b\r\nc\u202ed\u009be\x7f\xff"
	got := Terminal(hostile)
	for _, r := range got {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0x202e {
			t.Fatalf("control %U left in %q", r, got)
		}
	}
	if !strings.Contains(got, "a") || !strings.Contains(got, "c") {
		t.Errorf("text lost: %q", got)
	}
	if s := "plain – ünïcode ✓"; Terminal(s) != s {
		t.Errorf("plain text changed: %q", Terminal(s))
	}
	for _, in := range []string{"=1+1", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1", " =1", "\n=1", "＝1", "|cmd"} {
		if g := CSVCell(in); !strings.HasPrefix(g, "'") {
			t.Errorf("CSVCell(%q) = %q, not neutralised", in, g)
		}
	}
	for _, in := range []string{"10.0.0.1", "nginx", "", "a=b"} {
		if g := CSVCell(in); g != in {
			t.Errorf("CSVCell(%q) = %q", in, g)
		}
	}
}

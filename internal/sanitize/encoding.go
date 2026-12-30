package sanitize

import (
	"strings"
	"unicode"
)

// Terminal makes untrusted text safe to print: control characters, escape
// sequences and direction overrides are shown as visible escapes or dropped.
func Terminal(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029':
			return -1
		}
		return r
	}, s)
}

// CSVCell prefixes a cell that a spreadsheet could read as a formula. Quoting
// is the CSV writer's part.
func CSVCell(s string) string {
	t := strings.TrimLeftFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
	if t == "" {
		return s
	}
	if strings.ContainsRune("=+-@|%＝＋－＠", []rune(t)[0]) {
		return "'" + s
	}
	return s
}

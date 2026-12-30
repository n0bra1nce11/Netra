package archtest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestImportBoundaries(t *testing.T) {
	files, err := ShippedFiles("../..")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 3 {
		t.Fatalf("only %d shipped files found: the check is not looking at the code", len(files))
	}
	for _, v := range Check(files) {
		t.Error(v)
	}
}

// The check is worth nothing if it cannot see a violation.
func TestCheckDetectsViolations(t *testing.T) {
	cases := map[string]struct {
		path, src string
		want      int
	}{
		"exec outside platform":    {"internal/report/x.go", `package x; import "os/exec"; var _ = exec.Command`, 1},
		"exec in platform":         {"internal/platform/x.go", `package x; import "os/exec"; var _ = exec.Command`, 0},
		"http client in app":       {"internal/app/x.go", `package x; import "net/http"; var _ = http.Get`, 1},
		"aliased http client":      {"internal/app/x.go", `package x; import h "net/http"; var _ = h.DefaultClient`, 1},
		"dot import":               {"internal/app/x.go", `package x; import . "net/http"; var _ = Get`, 1},
		"http server in api":       {"internal/api/x.go", `package x; import "net/http"; var _ http.Handler`, 0},
		"dial outside transport":   {"internal/discovery/x.go", `package x; import "net"; var _ = net.Dial`, 1},
		"dialer outside transport": {"internal/discovery/x.go", `package x; import "net"; var _ net.Dialer`, 1},
		"dial in transport":        {"internal/transport/x.go", `package x; import "net"; var _ net.Dialer`, 0},
		"resolver anywhere":        {"internal/transport/x.go", `package x; import "net"; var _ = net.LookupHost`, 1},
		"tls dial":                 {"internal/protocol/x.go", `package x; import "crypto/tls"; var _ = tls.Dial`, 1},
		"model imports internal":   {"internal/model/x.go", `package x; import _ "github.com/n0bra1nce11/Netra/internal/app"`, 1},
		"transport imports api":    {"internal/transport/x.go", `package x; import _ "github.com/n0bra1nce11/Netra/internal/api"`, 1},
		"api skips app to scan":    {"internal/api/x.go", `package x; import _ "github.com/n0bra1nce11/Netra/internal/discovery"`, 1},
		"unsafe outside platform":  {"internal/app/x.go", `package x; import _ "unsafe"`, 1},
		"plugin and cgo":           {"internal/app/x.go", `package x; import "C"`, 1},
		"unguarded dialer in app":  {"internal/app/x.go", `package x; import "github.com/n0bra1nce11/Netra/internal/transport"; var _ = transport.SystemDial`, 1},
		"unguarded dialer in wire": {"internal/wire/x.go", `package x; import "github.com/n0bra1nce11/Netra/internal/transport"; var _ = transport.SystemDial`, 0},
		"test network shipped":     {"internal/app/x.go", `package x; import _ "github.com/n0bra1nce11/Netra/internal/testnet"`, 1},
		"reverse proxy":            {"internal/api/x.go", `package x; import _ "net/http/httputil"`, 1},
		"smtp":                     {"internal/app/x.go", `package x; import _ "net/smtp"`, 1},
		"rpc":                      {"internal/app/x.go", `package x; import _ "net/rpc"`, 1},
		"syslog":                   {"internal/app/x.go", `package x; import _ "log/syslog"`, 1},
		"raw syscall":              {"internal/app/x.go", `package x; import "syscall"; var _ = syscall.RawSyscall`, 1},
		"packet listener":          {"internal/app/x.go", `package x; import "net"; var _ net.ListenConfig`, 1},
		"file connection":          {"internal/app/x.go", `package x; import "net"; var _ = net.FileConn`, 1},
		"package under testdata":   {"internal/app/testdata/x.go", `package x; import "net"; var _ = net.Dial`, 2},
		"unlisted package":         {"internal/surprise/x.go", `package x`, 1},
		"raw sockets by syscall":   {"internal/app/x.go", `package x; import "syscall"; var _ = syscall.Socket`, 1},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			p := filepath.Join(root, c.path)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(c.src), 0o644); err != nil {
				t.Fatal(err)
			}
			files, err := ShippedFiles(root)
			if err != nil {
				t.Fatal(err)
			}
			if got := Check(files); len(got) != c.want {
				t.Errorf("got %d violations %v, want %d", len(got), got, c.want)
			}
		})
	}
}

// The documents may only name tests that exist.
func TestNamedTestsExist(t *testing.T) {
	have := map[string]bool{}
	err := filepath.WalkDir("..", func(p string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, err := os.ReadFile(p)
		for _, m := range regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w+)\(`).FindAllStringSubmatch(string(b), -1) {
			have[m[1]] = true
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	docs, _ := filepath.Glob("../../docs/*.md")
	n := 0
	for _, d := range docs {
		b, err := os.ReadFile(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range regexp.MustCompile("`((?:Test|Fuzz)[A-Z0-9]\\w*)`").FindAllStringSubmatch(string(b), -1) {
			if n++; !have[name[1]] {
				t.Errorf("%s names %s, which does not exist", filepath.Base(d), name[1])
			}
		}
	}
	if n < 50 {
		t.Errorf("only %d names found", n)
	}
}

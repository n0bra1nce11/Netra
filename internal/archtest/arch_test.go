package archtest

import (
	"os"
	"path/filepath"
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

// Package archtest checks the import and capability boundaries the security
// design depends on. It reads source files, so it sees every shipped package
// whatever the build tags say.
package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const module = "github.com/n0bra1nce11/Netra/"

// File is one parsed source file and the package directory that holds it.
type File struct {
	Path, Pkg string
	AST       *ast.File
}

// ShippedFiles parses the Go files that end up in the binary.
func ShippedFiles(root string) ([]File, error) {
	var out []File
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" ||
				rel == "internal/archtest" || rel == "internal/testnet") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		out = append(out, File{Path: rel, Pkg: filepath.ToSlash(filepath.Dir(rel)), AST: f})
		return nil
	})
	return out, err
}

// importsOnlyFrom lists imports that are confined to certain packages.
var importsOnlyFrom = map[string][]string{
	"os/exec": {"internal/platform"},
	"unsafe":  {"internal/platform"},
	"C":       {},
	"plugin":  {},
	// Standard packages that can open connections by themselves.
	"net/http/httputil": {}, "net/smtp": {}, "net/rpc": {}, "net/rpc/jsonrpc": {}, "net/textproto": {}, "log/syslog": {}, "net/http/cgi": {},
	"net/http/fcgi": {}, "net/http/httptest": {}, "expvar": {}, "net/http/pprof": {},
	module + "internal/testnet": {},
}

// symbolsOnlyFrom lists the ways to open a connection, and who may use them.
var symbolsOnlyFrom = map[string]map[string][]string{
	"net": {
		"Dial": {}, "DialTimeout": {}, "DialTCP": {}, "DialUDP": {}, "DialIP": {},
		"Dialer":   {"internal/transport"},
		"DialUnix": {"internal/control"},
		"Listen":   {"internal/api"}, "ListenTCP": {}, "ListenUnix": {"internal/control"}, "ListenUnixgram": {},
		"Resolver": {}, "DefaultResolver": {}, "LookupHost": {}, "LookupIP": {}, "LookupAddr": {},
		"LookupCNAME": {}, "LookupMX": {}, "LookupNS": {}, "LookupSRV": {}, "LookupTXT": {},
		"ResolveTCPAddr": {}, "ResolveIPAddr": {}, "ResolveUDPAddr": {},
		"ListenConfig": {}, "FileConn": {}, "FilePacketConn": {}, "FileListener": {}, "ListenPacket": {}, "ListenUDP": {}, "ListenIP": {}, "ListenMulticastUDP": {},
	},
	"net/http": {
		"Get": {}, "Head": {}, "Post": {}, "PostForm": {}, "Client": {}, "DefaultClient": {},
		"Transport": {}, "DefaultTransport": {}, "ProxyFromEnvironment": {},
		"ListenAndServe": {}, "ListenAndServeTLS": {},
	},
	"crypto/tls": {"Dial": {}, "DialWithDialer": {}, "Dialer": {}},
	"os":         {"StartProcess": {}},
	"syscall": {
		"Syscall": {}, "Syscall6": {}, "RawSyscall": {}, "RawSyscall6": {}, "AllThreadsSyscall": {},
		"Socket": {"internal/platform"}, "Connect": {}, "Exec": {}, "ForkExec": {}, "StartProcess": {},
	},
	module + "internal/transport": {"SystemDial": {"internal/wire"}},
	"golang.org/x/sys/unix":       {"Socket": {"internal/platform"}, "Connect": {}, "Exec": {}},
}

// internalDeps lists what the lower layers may import from this module. A
// package that is not listed here or in unlimited is a violation in itself.
var internalDeps = map[string][]string{
	"internal/version":   {},
	"internal/model":     {},
	"internal/sanitize":  {"internal/model"},
	"internal/config":    {"internal/model"},
	"internal/platform":  {"internal/model"},
	"internal/budget":    {"internal/model"},
	"internal/policy":    {"internal/model", "internal/platform", "internal/config"},
	"internal/transport": {"internal/model", "internal/policy", "internal/budget"},
	"internal/protocol":  {"internal/model", "internal/transport", "internal/policy", "internal/sanitize"},
	"internal/discovery": {"internal/model", "internal/sanitize", "internal/transport", "internal/protocol", "internal/policy", "internal/budget", "internal/platform"},
	"internal/adapter":   {"internal/model", "internal/sanitize"},
	"internal/registry":  {"internal/model"},
	"internal/compare":   {"internal/model"},
	"internal/rules":     {"internal/model", "internal/compare"},
	"internal/storage":   {"internal/model", "internal/sanitize", "internal/registry"},
	"internal/report":    {"internal/model", "internal/sanitize"},
	"internal/auth":      {},
	"internal/webui":     {},
	"internal/jobs":      {"internal/model"},
}

// unlimited packages sit above the layers; the deny rules still apply.
var unlimited = []string{"cmd/netra", "internal/app", "internal/api", "internal/cli", "internal/control", "internal/schedule", "internal/wire", "internal/lab"}

// scanning packages are reached through internal/app only.
var scanning = []string{"internal/discovery", "internal/transport", "internal/protocol", "internal/adapter", "internal/budget"}

// Check returns one line for each violation.
func Check(files []File) []string {
	var out []string
	bad := func(f File, format string, a ...any) {
		out = append(out, f.Path+": "+fmt.Sprintf(format, a...))
	}
	for _, f := range files {
		if _, listed := internalDeps[f.Pkg]; !listed && !slices.Contains(unlimited, f.Pkg) {
			bad(f, "package %s has no entry in the architecture rules", f.Pkg)
		}
		names := map[string]string{} // local name -> guarded import path
		for _, im := range f.AST.Imports {
			path, _ := strconv.Unquote(im.Path.Value)
			if allowed, ok := importsOnlyFrom[path]; ok && !slices.Contains(allowed, f.Pkg) {
				bad(f, "imports %s", path)
			}
			if rel, ok := strings.CutPrefix(path, module); ok {
				if allowed, listed := internalDeps[f.Pkg]; listed && !slices.Contains(allowed, rel) {
					bad(f, "%s must not import %s", f.Pkg, rel)
				}
				if (f.Pkg == "internal/api" || f.Pkg == "internal/cli" || f.Pkg == "internal/control") && slices.Contains(scanning, rel) {
					bad(f, "%s must reach %s through internal/app", f.Pkg, rel)
				}
			}
			if _, ok := symbolsOnlyFrom[path]; ok {
				name := path[strings.LastIndex(path, "/")+1:]
				if im.Name != nil {
					name = im.Name.Name
				}
				if name == "." {
					bad(f, "dot import of %s hides what is used", path)
					continue
				}
				names[name] = path
			}
		}
		ast.Inspect(f.AST, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || names[id.Name] == "" {
				return true
			}
			path := names[id.Name]
			if allowed, ok := symbolsOnlyFrom[path][sel.Sel.Name]; ok && !slices.Contains(allowed, f.Pkg) {
				bad(f, "uses %s.%s", path, sel.Sel.Name)
			}
			return true
		})
	}
	return out
}

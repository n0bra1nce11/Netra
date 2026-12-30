package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func run(t *testing.T, args ...string) (code int, out, errOut string) {
	t.Helper()
	var o, e bytes.Buffer
	code = Execute(context.Background(), args, strings.NewReader(""), &o, &e)
	return code, o.String(), e.String()
}

func TestVersionJSON(t *testing.T) {
	code, out, errOut := run(t, "version", "--json")
	if code != ExitOK || errOut != "" {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("stdout is not JSON: %v: %q", err, out)
	}
	for _, k := range []string{"schema_version", "name", "version", "commit", "go", "platform"} {
		if _, ok := v[k]; !ok {
			t.Errorf("missing field %q in %s", k, out)
		}
	}
	if v["name"] != "netra" {
		t.Errorf("name = %v", v["name"])
	}
}

func TestUnknownCommandExit2(t *testing.T) {
	for _, args := range [][]string{{"frobnicate"}, {"version", "--no-such-flag"}, {"version", "extra"}} {
		code, out, errOut := run(t, args...)
		if code != ExitUsage {
			t.Errorf("%v: code %d, want %d", args, code, ExitUsage)
		}
		if out != "" || errOut == "" {
			t.Errorf("%v: stdout %q, stderr %q", args, out, errOut)
		}
	}
}

func TestInterfacesJSON(t *testing.T) {
	code, out, errOut := run(t, "interfaces", "--json")
	if code != ExitOK {
		t.Fatalf("code %d: %s", code, errOut)
	}
	var v struct {
		SchemaVersion int `json:"schema_version"`
		Interfaces    []struct {
			Name      string `json:"name"`
			Scannable *bool  `json:"scannable"`
		} `json:"interfaces"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || v.SchemaVersion != 1 || len(v.Interfaces) == 0 || v.Interfaces[0].Scannable == nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// The documentation names every command there is.
func TestCommandsAreDocumented(t *testing.T) {
	b, err := os.ReadFile("../../docs/CLI.md")
	if err != nil {
		t.Fatal(err)
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, x := range c.Commands() {
			if x.Name() == "help" || x.Name() == "completion" {
				continue
			}
			if !x.HasSubCommands() && !strings.Contains(string(b), "`"+x.CommandPath()) {
				t.Errorf("docs/CLI.md does not have %s", x.CommandPath())
			}
			walk(x)
		}
	}
	walk(newRoot())
}

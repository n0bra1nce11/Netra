package adapter

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// ErrActiveUnavailable is returned by Run.
var ErrActiveUnavailable = errors.New("active scans with an external tool are not available; import its XML output instead")

const whyInactive = "Nmap opens its own connections, so Netra cannot check the approval, route and shared limits before each connection. Its results can be imported."

// Capability says what can be done with an external scanner.
type Capability struct {
	Tool      string `json:"tool"`
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Import    bool   `json:"import"`
	Reason    string `json:"reason"`
}

// Detect looks for the tool without running it.
func Detect() Capability {
	c := Capability{Tool: "nmap", Import: true, Reason: whyInactive}
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(d) {
			continue
		}
		if i, err := os.Stat(filepath.Join(d, "nmap")); err == nil && i.Mode().IsRegular() && i.Mode()&0o111 != 0 {
			c.Installed = true
			break
		}
	}
	return c
}

// Run refuses: the approved design allows an active adapter only if it can be
// held to the same checks as a native scan, and Nmap offers no way to do so.
func Run(context.Context, model.Approval, func(model.Observation) error) (model.Coverage, error) {
	return model.Coverage{}, ErrActiveUnavailable
}

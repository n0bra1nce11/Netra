// Package version holds build identity. Commit is read from the build
// metadata Go embeds, so that a build needs no linker flags to be traceable.
package version

import (
	"runtime"
	"runtime/debug"
)

// Version is the product version.
const Version = "1.1.0"

// Info is the stable JSON description of a build.
type Info struct {
	SchemaVersion int    `json:"schema_version"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	Commit        string `json:"commit"`
	Modified      bool   `json:"modified"`
	Go            string `json:"go"`
	Platform      string `json:"platform"`
}

// Get returns the identity of the running binary.
func Get() Info {
	i := Info{SchemaVersion: 1, Name: "netra", Version: Version, Commit: "unknown",
		Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH}
	if b, ok := debug.ReadBuildInfo(); ok {
		for _, s := range b.Settings {
			switch s.Key {
			case "vcs.revision":
				i.Commit = s.Value
			case "vcs.modified":
				i.Modified = s.Value == "true"
			}
		}
	}
	return i
}

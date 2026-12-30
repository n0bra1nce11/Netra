// Package webui holds the built dashboard. A source checkout has only a
// placeholder until "make web" ran; the server then says so.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Assets returns the dashboard's files.
func Assets() fs.FS {
	f, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // the directory is part of the package
	}
	return f
}

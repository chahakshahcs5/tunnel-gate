package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var raw embed.FS

// Dist returns the built SPA filesystem rooted at dist/.
func Dist() (fs.FS, error) {
	return fs.Sub(raw, "dist")
}

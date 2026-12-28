// Package web embeds the built UI (web/dist) and serves it as a single-page app.
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"slices"

	"github.com/trick77/ship/kit/spa"
)

// distFS holds the Vite build, or only .gitkeep in a fresh clone (ship check empties it before the UI build; the
// image builds its own).
//
//go:embed all:dist
var distFS embed.FS

// placeholder is what an unbuilt binary answers on the app's routes, with a 503: a Go-only build says so instead of
// serving a blank page.
//
//go:embed placeholder.html
var placeholder []byte

// Dist is the embedded UI build, rooted at dist.
func Dist() fs.FS {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		panic(err) // dist is embedded at build time; this is a programmer error
	}
	return sub
}

// Handler serves d: files as they are, the shell on the app's routes, a real 404 everywhere else.
func Handler(d fs.FS) http.Handler {
	return spa.Handler(d, spa.Options{
		APIPrefix:   "/api",
		Placeholder: placeholder,
		Routes:      shellRoute,
	})
}

// routes are the paths of ui/src/router.ts; a test compares the two.
var routes = []string{
	"/", "/incidents", "/signals", "/queries", "/statistics", "/devices", "/profiles", "/lists", "/settings",
}

// shellRoute is the app's route allowlist. Anything else is a real 404, so a typo does not look like an empty page.
func shellRoute(path string) bool { return slices.Contains(routes, path) }

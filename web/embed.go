// Package web incorpora la console (React + Vite) servita dall'host.
//
// Il sorgente sta in web/ui; la build (make ui) finisce in web/dist, che è
// versionata: un "go build" funziona senza Node.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS è il contenuto di web/dist, con index.html alla radice.
var FS fs.FS = mustSub(dist, "dist")

func mustSub(f fs.FS, dir string) fs.FS {
	s, err := fs.Sub(f, dir)
	if err != nil {
		panic(err)
	}
	return s
}
